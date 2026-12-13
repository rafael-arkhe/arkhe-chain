//! Deterministic pre-token torque, velocity, and joint-limit clamping (CG-2).
//!
//! Clamping is ALWAYS executed unconditionally BEFORE any cryptographic
//! authorization token validation. Non-finite inputs (NaN/Inf) fail closed.

use arkhe_ethercat_bus::{ActuatorMap, DOF_COUNT};
use arkhe_kernel::kill_switch_model::{allows_actuation, EStopState};
use arkhe_safety_shm::ActuatorCommandEnvelope;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JointLimits {
    pub joint_id: String,
    pub max_torque_nm: f64,
    pub max_velocity_rad_s: f64,
    pub min_position_rad: f64,
    pub max_position_rad: f64,
}

impl JointLimits {
    pub fn is_valid(&self) -> bool {
        self.max_torque_nm.is_finite()
            && self.max_torque_nm > 0.0
            && self.max_velocity_rad_s.is_finite()
            && self.max_velocity_rad_s > 0.0
            && self.min_position_rad.is_finite()
            && self.max_position_rad.is_finite()
            && self.min_position_rad <= self.max_position_rad
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActuatorCommand {
    pub joint_id: String,
    pub torque_nm: f64,
    pub velocity_rad_s: f64,
    pub position_rad: f64,
    pub payload_nonce: u64,
    pub auth_token_hex: Option<String>,
}

impl ActuatorCommand {
    /// Deterministic canonical BLAKE3 digest signed by the governance authority.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE:SAFETY:ACTUATOR_CMD:v1\0");
        hasher.update(self.joint_id.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&self.torque_nm.to_bits().to_le_bytes());
        hasher.update(&self.velocity_rad_s.to_bits().to_le_bytes());
        hasher.update(&self.position_rad.to_bits().to_le_bytes());
        hasher.update(&self.payload_nonce.to_le_bytes());
        *hasher.finalize().as_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClampedCommand {
    pub joint_id: String,
    pub torque_nm: f64,
    pub velocity_rad_s: f64,
    pub position_rad: f64,
    pub torque_clamped: bool,
    pub velocity_clamped: bool,
    pub position_clamped: bool,
    pub telemetry_corrupted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TokenVerdict {
    Valid,
    Missing,
    InvalidFormat,
    InvalidSignature,
    VerifierUnavailable,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandEvaluation {
    pub clamped: ClampedCommand,
    /// Always `true` — confirms deterministic clamp executed before token check.
    pub pre_token_clamp_applied: bool,
    pub token_verdict: TokenVerdict,
    pub released_to_wbc: bool,
    pub applied_torque_nm: f64,
    pub safety_state: EStopState,
    pub fail_closed_triggered: bool,
}

/// Apply deterministic torque, velocity, and joint-position clamps BEFORE any token check.
pub fn apply_pre_token_clamp(cmd: &ActuatorCommand, limits: &JointLimits) -> ClampedCommand {
    if !limits.is_valid()
        || !cmd.torque_nm.is_finite()
        || !cmd.velocity_rad_s.is_finite()
        || !cmd.position_rad.is_finite()
    {
        let safe_pos = if limits.is_valid() {
            0.0_f64.clamp(limits.min_position_rad, limits.max_position_rad)
        } else {
            0.0
        };
        return ClampedCommand {
            joint_id: cmd.joint_id.clone(),
            torque_nm: 0.0,
            velocity_rad_s: 0.0,
            position_rad: safe_pos,
            torque_clamped: true,
            velocity_clamped: true,
            position_clamped: true,
            telemetry_corrupted: true,
        };
    }

    let clamped_torque = cmd
        .torque_nm
        .clamp(-limits.max_torque_nm, limits.max_torque_nm);
    let clamped_velocity = cmd
        .velocity_rad_s
        .clamp(-limits.max_velocity_rad_s, limits.max_velocity_rad_s);
    let clamped_position = cmd
        .position_rad
        .clamp(limits.min_position_rad, limits.max_position_rad);

    ClampedCommand {
        joint_id: cmd.joint_id.clone(),
        torque_nm: clamped_torque,
        velocity_rad_s: clamped_velocity,
        position_rad: clamped_position,
        torque_clamped: (clamped_torque - cmd.torque_nm).abs() > f64::EPSILON,
        velocity_clamped: (clamped_velocity - cmd.velocity_rad_s).abs() > f64::EPSILON,
        position_clamped: (clamped_position - cmd.position_rad).abs() > f64::EPSILON,
        telemetry_corrupted: false,
    }
}

/// Validate the cryptographic authorization token (Ed25519 over canonical command digest).
/// Invoked strictly AFTER `apply_pre_token_clamp`.
pub fn verify_command_token(
    cmd: &ActuatorCommand,
    verifying_key: Option<&VerifyingKey>,
) -> TokenVerdict {
    let Some(token_hex) = cmd.auth_token_hex.as_deref() else {
        return TokenVerdict::Missing;
    };
    if token_hex.trim().is_empty() {
        return TokenVerdict::Missing;
    }
    let Some(vk) = verifying_key else {
        return TokenVerdict::VerifierUnavailable;
    };
    let Ok(sig_bytes) = hex::decode(token_hex.trim()) else {
        return TokenVerdict::InvalidFormat;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return TokenVerdict::InvalidFormat;
    };
    let signature = Signature::from_bytes(&sig_arr);
    let digest = cmd.signing_digest();
    match vk.verify(&digest, &signature) {
        Ok(()) => TokenVerdict::Valid,
        Err(_) => TokenVerdict::InvalidSignature,
    }
}

/// Full deterministic evaluation pipeline:
/// 1. Pre-token clamp (ALWAYS runs first, even on unknown joints or invalid/missing tokens).
/// 2. Corrupted telemetry fail-closed check.
/// 3. Cryptographic token validation.
/// 4. Release decision gated by `EStopState::Nominal` and `TokenVerdict::Valid`.
pub fn evaluate_actuator_command(
    cmd: &ActuatorCommand,
    limits_map: &HashMap<String, JointLimits>,
    verifying_key: Option<&VerifyingKey>,
    safety_state: EStopState,
) -> CommandEvaluation {
    // STEP 1: Pre-token clamp (unconditional).
    let clamped = match limits_map.get(&cmd.joint_id) {
        Some(limits) => apply_pre_token_clamp(cmd, limits),
        None => ClampedCommand {
            joint_id: cmd.joint_id.clone(),
            torque_nm: 0.0,
            velocity_rad_s: 0.0,
            position_rad: 0.0,
            torque_clamped: true,
            velocity_clamped: true,
            position_clamped: true,
            telemetry_corrupted: true,
        },
    };

    // STEP 2: Cryptographic token verification (strictly AFTER clamping).
    let token_verdict = verify_command_token(cmd, verifying_key);

    // STEP 3: Fail-closed release gate.
    let fail_closed_triggered = clamped.telemetry_corrupted;
    let released_to_wbc = !fail_closed_triggered
        && allows_actuation(safety_state)
        && token_verdict == TokenVerdict::Valid;
    let applied_torque_nm = if released_to_wbc {
        clamped.torque_nm
    } else {
        0.0
    };

    CommandEvaluation {
        clamped,
        pre_token_clamp_applied: true,
        token_verdict,
        released_to_wbc,
        applied_torque_nm,
        safety_state,
        fail_closed_triggered,
    }
}

/// Limites físicos de junta sem alocação (indexados por `JointId::index()` no laço RT 1 kHz).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct JointLimitsFixed {
    pub max_torque_nm: f64,
    pub max_velocity_rad_s: f64,
    pub min_position_rad: f64,
    pub max_position_rad: f64,
}

impl JointLimitsFixed {
    pub fn is_valid(&self) -> bool {
        self.max_torque_nm.is_finite()
            && self.max_torque_nm > 0.0
            && self.max_velocity_rad_s.is_finite()
            && self.max_velocity_rad_s > 0.0
            && self.min_position_rad.is_finite()
            && self.max_position_rad.is_finite()
            && self.min_position_rad <= self.max_position_rad
    }

    /// Constrói a tabela estática de 33 limites a partir do `ActuatorMap::humanoid_33dof()`.
    pub fn from_humanoid_33dof() -> [Self; DOF_COUNT] {
        let map = ActuatorMap::humanoid_33dof();
        core::array::from_fn(|i| {
            let l = map.specs()[i].limits;
            Self {
                max_torque_nm: f64::from(l.max_torque_nm),
                max_velocity_rad_s: f64::from(l.max_velocity_rad_s),
                min_position_rad: f64::from(l.min_position_rad),
                max_position_rad: f64::from(l.max_position_rad),
            }
        })
    }
}

/// Resultado zero-alocação da avaliação de um `ActuatorCommandEnvelope` no laço 1 kHz.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EnvelopeEvaluation {
    pub joint_id: u8,
    pub clamped_torque_nm: f64,
    pub clamped_velocity_rad_s: f64,
    pub clamped_position_rad: f64,
    pub any_clamped: bool,
    pub pre_token_clamp_applied: bool,
    pub token_verdict: TokenVerdict,
    pub released_to_ethercat: bool,
    pub applied_torque_nm: f64,
    pub safety_state: EStopState,
    pub fail_closed_triggered: bool,
}

/// Pipeline determinístico zero-alocação para envelopes SHM (`CG-2`, `AAE-1`, `AAE-4`):
/// 1. Aplica clamp de torque/velocidade/posição INCONDICIONALMENTE antes da verificação Ed25519.
/// 2. Rejeita valores não finitos (`NaN`/`Inf`) ou `joint_id >= 33` em modo fail-closed.
/// 3. Verifica assinatura Ed25519 e expiração diretamente no daemon (nunca confia em flags do Arkhe).
/// 4. Libera para o `EtherCatMaster` somente se `EStopState::Nominal` e `TokenVerdict::Valid`.
pub fn evaluate_shm_envelope(
    envelope: &ActuatorCommandEnvelope,
    limits_table: &[JointLimitsFixed; DOF_COUNT],
    verifying_key: Option<&VerifyingKey>,
    safety_state: EStopState,
    now_ns: i64,
) -> EnvelopeEvaluation {
    // ETAPA 1: Clamp pré-token incondicional (zero alocação).
    let (
        clamped_torque_nm,
        clamped_velocity_rad_s,
        clamped_position_rad,
        any_clamped,
        telemetry_corrupted,
    ) = if (envelope.joint_id as usize) >= DOF_COUNT {
        (0.0, 0.0, 0.0, true, true)
    } else {
        let limits = limits_table[envelope.joint_id as usize];
        if !limits.is_valid()
            || !envelope.target_torque_nm.is_finite()
            || !envelope.target_velocity_rad_s.is_finite()
            || !envelope.target_position_rad.is_finite()
        {
            let safe_pos = if limits.is_valid() {
                0.0_f64.clamp(limits.min_position_rad, limits.max_position_rad)
            } else {
                0.0
            };
            (0.0, 0.0, safe_pos, true, true)
        } else {
            let ct = envelope
                .target_torque_nm
                .clamp(-limits.max_torque_nm, limits.max_torque_nm);
            let cv = envelope
                .target_velocity_rad_s
                .clamp(-limits.max_velocity_rad_s, limits.max_velocity_rad_s);
            let cp = envelope
                .target_position_rad
                .clamp(limits.min_position_rad, limits.max_position_rad);
            let clamped = (ct - envelope.target_torque_nm).abs() > f64::EPSILON
                || (cv - envelope.target_velocity_rad_s).abs() > f64::EPSILON
                || (cp - envelope.target_position_rad).abs() > f64::EPSILON;
            (ct, cv, cp, clamped, false)
        }
    };

    // ETAPA 2: Verificação criptográfica Ed25519 (estritamente APÓS o clamp).
    let token_verdict = match verifying_key {
        None => TokenVerdict::VerifierUnavailable,
        Some(vk) => {
            if envelope.expires_at_ns > 0 && now_ns > envelope.expires_at_ns {
                TokenVerdict::InvalidSignature
            } else if envelope.verify(vk).is_ok() {
                TokenVerdict::Valid
            } else {
                TokenVerdict::InvalidSignature
            }
        }
    };

    // ETAPA 3: Portão de liberação fail-closed.
    let fail_closed_triggered = telemetry_corrupted;
    let released_to_ethercat = !fail_closed_triggered
        && allows_actuation(safety_state)
        && token_verdict == TokenVerdict::Valid;
    let applied_torque_nm = if released_to_ethercat {
        clamped_torque_nm
    } else {
        0.0
    };

    EnvelopeEvaluation {
        joint_id: envelope.joint_id,
        clamped_torque_nm,
        clamped_velocity_rad_s,
        clamped_position_rad,
        any_clamped,
        pre_token_clamp_applied: true,
        token_verdict,
        released_to_ethercat,
        applied_torque_nm,
        safety_state,
        fail_closed_triggered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn default_limits() -> HashMap<String, JointLimits> {
        let mut m = HashMap::new();
        m.insert(
            "hip_left".into(),
            JointLimits {
                joint_id: "hip_left".into(),
                max_torque_nm: 45.0,
                max_velocity_rad_s: 6.0,
                min_position_rad: -1.5,
                max_position_rad: 1.5,
            },
        );
        m
    }

    #[test]
    fn clamps_over_torque_even_when_token_is_missing_or_invalid() {
        let limits = default_limits();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let vk = key.verifying_key();

        for token in [None, Some("not-hex".into()), Some("00".repeat(64))] {
            let cmd = ActuatorCommand {
                joint_id: "hip_left".into(),
                torque_nm: 250.0,
                velocity_rad_s: -20.0,
                position_rad: 5.0,
                payload_nonce: 1,
                auth_token_hex: token,
            };
            let eval = evaluate_actuator_command(&cmd, &limits, Some(&vk), EStopState::Nominal);
            assert!(eval.pre_token_clamp_applied);
            assert_eq!(eval.clamped.torque_nm, 45.0);
            assert_eq!(eval.clamped.velocity_rad_s, -6.0);
            assert_eq!(eval.clamped.position_rad, 1.5);
            assert!(eval.clamped.torque_clamped);
            assert!(!eval.released_to_wbc);
            assert_eq!(eval.applied_torque_nm, 0.0);
        }
    }

    #[test]
    fn valid_token_releases_clamped_command_in_nominal_state() {
        let limits = default_limits();
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let vk = key.verifying_key();

        let mut cmd = ActuatorCommand {
            joint_id: "hip_left".into(),
            torque_nm: 120.0,
            velocity_rad_s: 3.0,
            position_rad: 0.5,
            payload_nonce: 42,
            auth_token_hex: None,
        };
        let sig = key.sign(&cmd.signing_digest());
        cmd.auth_token_hex = Some(hex::encode(sig.to_bytes()));

        let eval = evaluate_actuator_command(&cmd, &limits, Some(&vk), EStopState::Nominal);
        assert!(eval.pre_token_clamp_applied);
        assert_eq!(eval.token_verdict, TokenVerdict::Valid);
        assert!(eval.released_to_wbc);
        assert_eq!(eval.applied_torque_nm, 45.0);
    }

    #[test]
    fn nan_or_inf_command_fails_closed() {
        let limits = default_limits();
        let cmd = ActuatorCommand {
            joint_id: "hip_left".into(),
            torque_nm: f64::NAN,
            velocity_rad_s: f64::INFINITY,
            position_rad: 0.0,
            payload_nonce: 2,
            auth_token_hex: None,
        };
        let eval = evaluate_actuator_command(&cmd, &limits, None, EStopState::Nominal);
        assert!(eval.pre_token_clamp_applied);
        assert!(eval.fail_closed_triggered);
        assert_eq!(eval.clamped.torque_nm, 0.0);
        assert!(!eval.released_to_wbc);
    }
}
