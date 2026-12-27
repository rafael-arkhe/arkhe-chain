//! Deterministic pre-token torque, velocity, and joint-limit clamping (CG-2).
//!
//! Clamping is ALWAYS executed unconditionally BEFORE any cryptographic
//! authorization token validation. Non-finite inputs (NaN/Inf) fail closed.

use crate::active_stop::JointMotionState;
use arkhe_kernel::kill_switch_model::{allows_actuation, EStopState};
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
#[serde(deny_unknown_fields)]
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

/// Inércia nominal positiva (kg·m²) atribuída a cada junta no estado inicial em repouso.
pub const NOMINAL_JOINT_INERTIA_KG_M2: f64 = 0.8;

/// Constrói em memória o mapa canônico de limites das 33 juntas do humanóide diretamente a
/// partir de [`arkhe_ethercat_types::ActuatorMap::humanoid_33dof`], sem depender de arquivos
/// URDF/MJCF em disco no diretório de trabalho (`cwd`).
pub fn canonical_33dof_limits_from_actuator_map() -> HashMap<String, JointLimits> {
    let actuator_map = arkhe_ethercat_types::ActuatorMap::humanoid_33dof();
    let specs = actuator_map.specs();
    let mut limits = HashMap::with_capacity(specs.len());
    for spec in specs {
        let joint_id = spec.id.name().to_string();
        limits.insert(
            joint_id.clone(),
            JointLimits {
                joint_id,
                max_torque_nm: f64::from(spec.limits.max_torque_nm),
                max_velocity_rad_s: f64::from(spec.limits.max_velocity_rad_s),
                min_position_rad: f64::from(spec.limits.min_position_rad),
                max_position_rad: f64::from(spec.limits.max_position_rad),
            },
        );
    }
    limits
}

/// Constrói em memória o estado cinemático inicial em repouso (posição e velocidade zero,
/// inércia nominal positiva) das 33 juntas canônicas derivadas de
/// [`arkhe_ethercat_types::ActuatorMap::humanoid_33dof`].
pub fn canonical_33dof_initial_joints() -> Vec<JointMotionState> {
    let actuator_map = arkhe_ethercat_types::ActuatorMap::humanoid_33dof();
    let specs = actuator_map.specs();
    let mut joints = Vec::with_capacity(specs.len());
    for spec in specs {
        joints.push(JointMotionState {
            joint_id: spec.id.name().to_string(),
            velocity_rad_s: 0.0,
            position_rad: 0.0,
            inertia_kg_m2: NOMINAL_JOINT_INERTIA_KG_M2,
        });
    }
    joints
}

/// Carrega os limites físicos canônicos das 33 juntas do humanóide a partir dos modelos
/// URDF e MJCF versionados, após validar deterministicamente a paridade contra
/// [`arkhe_ethercat_types::ActuatorMap::humanoid_33dof`].
pub fn canonical_humanoid_33dof_limits(
) -> Result<HashMap<String, JointLimits>, Vec<arkhe_ethercat_types::ParityViolation>> {
    let (urdf_spec, _mjcf_spec) = arkhe_ethercat_types::validate_canonical_humanoid_33dof_models()?;
    let mut limits = HashMap::with_capacity(urdf_spec.joints.len());
    for joint in urdf_spec.joints {
        limits.insert(
            joint.name.clone(),
            JointLimits {
                joint_id: joint.name,
                max_torque_nm: joint.max_torque_nm,
                max_velocity_rad_s: joint.max_velocity_rad_s,
                min_position_rad: joint.min_position_rad,
                max_position_rad: joint.max_position_rad,
            },
        );
    }
    Ok(limits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_ethercat_types::{
        validate_urdf_mjcf_parity, ActuatorMap, JointId, CANONICAL_MJCF_REL_PATH,
        CANONICAL_URDF_REL_PATH,
    };
    use arkhe_safety_core::CANONICAL_JOINT_ACTUATOR_IDS;
    use ed25519_dalek::{Signer, SigningKey};
    use std::path::Path;

    #[test]
    fn clamp_limits_match_canonical_urdf_and_actuator_map() {
        let limits = canonical_humanoid_33dof_limits()
            .expect("paridade canônica URDF/MJCF/ActuatorMap deve ser válida");
        assert_eq!(limits.len(), CANONICAL_JOINT_ACTUATOR_IDS.len());

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("raiz do repositório acessível");
        let urdf_xml = std::fs::read_to_string(repo_root.join(CANONICAL_URDF_REL_PATH))
            .expect("leitura do URDF canônico");
        let mjcf_xml = std::fs::read_to_string(repo_root.join(CANONICAL_MJCF_REL_PATH))
            .expect("leitura do MJCF canônico");

        let actuator_map = ActuatorMap::humanoid_33dof();
        let (urdf_spec, mjcf_spec) = validate_urdf_mjcf_parity(&urdf_xml, &mjcf_xml, &actuator_map)
            .expect("URDF e MJCF em disco devem manter paridade com ActuatorMap");

        for spec in actuator_map.specs() {
            let joint_name = spec.id.name();
            let daemon_limit = limits
                .get(joint_name)
                .unwrap_or_else(|| panic!("junta canônica ausente no clamp: {joint_name}"));
            assert!(daemon_limit.is_valid());

            let urdf_joint = urdf_spec
                .joints
                .iter()
                .find(|j| j.name == joint_name)
                .unwrap_or_else(|| panic!("junta ausente no URDF: {joint_name}"));
            let mjcf_joint = mjcf_spec
                .joints
                .iter()
                .find(|j| j.name == joint_name)
                .unwrap_or_else(|| panic!("junta ausente no MJCF: {joint_name}"));

            assert_eq!(daemon_limit.min_position_rad, urdf_joint.min_position_rad);
            assert_eq!(daemon_limit.max_position_rad, urdf_joint.max_position_rad);
            assert_eq!(
                daemon_limit.max_velocity_rad_s,
                urdf_joint.max_velocity_rad_s
            );
            assert_eq!(daemon_limit.max_torque_nm, urdf_joint.max_torque_nm);

            assert_eq!(daemon_limit.min_position_rad, mjcf_joint.min_position_rad);
            assert_eq!(daemon_limit.max_position_rad, mjcf_joint.max_position_rad);
            assert_eq!(
                daemon_limit.max_velocity_rad_s,
                mjcf_joint.max_velocity_rad_s
            );
            assert_eq!(daemon_limit.max_torque_nm, mjcf_joint.max_torque_nm);

            assert_eq!(
                daemon_limit.min_position_rad as f32,
                spec.limits.min_position_rad
            );
            assert_eq!(
                daemon_limit.max_position_rad as f32,
                spec.limits.max_position_rad
            );
            assert_eq!(
                daemon_limit.max_velocity_rad_s as f32,
                spec.limits.max_velocity_rad_s
            );
            assert_eq!(daemon_limit.max_torque_nm as f32, spec.limits.max_torque_nm);
        }
    }

    #[test]
    fn clamps_over_torque_even_when_token_is_missing_or_invalid() {
        let limits = canonical_humanoid_33dof_limits().expect("limites canônicos válidos");
        let joint = JointId::LeftHipPitch;
        let expected = &limits[joint.name()];
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let vk = key.verifying_key();

        for token in [None, Some("not-hex".into()), Some("00".repeat(64))] {
            let cmd = ActuatorCommand {
                joint_id: joint.name().into(),
                torque_nm: 250.0,
                velocity_rad_s: -20.0,
                position_rad: 5.0,
                payload_nonce: 1,
                auth_token_hex: token,
            };
            let eval = evaluate_actuator_command(&cmd, &limits, Some(&vk), EStopState::Nominal);
            assert!(eval.pre_token_clamp_applied);
            assert_eq!(eval.clamped.torque_nm, expected.max_torque_nm);
            assert_eq!(eval.clamped.velocity_rad_s, -expected.max_velocity_rad_s);
            assert_eq!(eval.clamped.position_rad, expected.max_position_rad);
            assert!(eval.clamped.torque_clamped);
            assert!(!eval.released_to_wbc);
            assert_eq!(eval.applied_torque_nm, 0.0);
        }
    }

    #[test]
    fn valid_token_releases_clamped_command_in_nominal_state() {
        let limits = canonical_humanoid_33dof_limits().expect("limites canônicos válidos");
        let joint = JointId::LeftHipPitch;
        let expected = &limits[joint.name()];
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let vk = key.verifying_key();

        let mut cmd = ActuatorCommand {
            joint_id: joint.name().into(),
            torque_nm: 220.0,
            velocity_rad_s: 3.0,
            position_rad: -0.5,
            payload_nonce: 42,
            auth_token_hex: None,
        };
        let sig = key.sign(&cmd.signing_digest());
        cmd.auth_token_hex = Some(hex::encode(sig.to_bytes()));

        let eval = evaluate_actuator_command(&cmd, &limits, Some(&vk), EStopState::Nominal);
        assert!(eval.pre_token_clamp_applied);
        assert_eq!(eval.token_verdict, TokenVerdict::Valid);
        assert!(eval.released_to_wbc);
        assert_eq!(eval.applied_torque_nm, expected.max_torque_nm);
    }

    #[test]
    fn canonical_33dof_actuator_map_constructors_populate_all_joints_in_memory() {
        let actuator_map = ActuatorMap::humanoid_33dof();
        let limits = canonical_33dof_limits_from_actuator_map();
        let initial_joints = canonical_33dof_initial_joints();

        assert_eq!(limits.len(), CANONICAL_JOINT_ACTUATOR_IDS.len());
        assert_eq!(initial_joints.len(), CANONICAL_JOINT_ACTUATOR_IDS.len());
        assert!(!limits.contains_key("hip_left"));

        for (spec, joint_state) in actuator_map.specs().iter().zip(initial_joints.iter()) {
            let name = spec.id.name();
            let limit = limits
                .get(name)
                .unwrap_or_else(|| panic!("junta canônica ausente no mapa em memória: {name}"));
            assert!(limit.is_valid());
            assert_eq!(limit.max_torque_nm, f64::from(spec.limits.max_torque_nm));
            assert_eq!(
                limit.max_velocity_rad_s,
                f64::from(spec.limits.max_velocity_rad_s)
            );
            assert_eq!(
                limit.min_position_rad,
                f64::from(spec.limits.min_position_rad)
            );
            assert_eq!(
                limit.max_position_rad,
                f64::from(spec.limits.max_position_rad)
            );

            assert_eq!(joint_state.joint_id, name);
            assert_eq!(joint_state.position_rad, 0.0);
            assert_eq!(joint_state.velocity_rad_s, 0.0);
            assert!(joint_state.inertia_kg_m2.is_finite() && joint_state.inertia_kg_m2 > 0.0);
        }
    }

    #[test]
    fn nan_or_inf_command_fails_closed() {
        let limits = canonical_humanoid_33dof_limits().expect("limites canônicos válidos");
        let cmd = ActuatorCommand {
            joint_id: JointId::LeftHipPitch.name().into(),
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
