//! Mapa determinístico de atuadores de 33 DOF para corpo humanóide, dividido em
//! 18 DOF superiores (tronco, pescoço e braços) e 15 DOF inferiores (pelve e pernas),
//! com validação de limites físicos antes da transmissão de quadros EtherCAT.

use crate::cia402::{Cia402State, OperationMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Número total de graus de liberdade (escravos EtherCAT CiA 402).
pub const DOF_COUNT: usize = 33;
/// Número de graus de liberdade do grupo superior (tronco, pescoço e braços).
pub const UPPER_DOF_COUNT: usize = 18;
/// Número de graus de liberdade do grupo inferior (pelve e pernas).
pub const LOWER_DOF_COUNT: usize = 15;

/// Agrupamento lógico de atuadores do corpo humanóide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActuatorGroup {
    /// 18 DOF: tronco (3), pescoço (3), braço esquerdo (6) e braço direito (6).
    UpperBody,
    /// 15 DOF: pelve (3), perna esquerda (6) e perna direita (6).
    LowerBody,
}

/// Identificador canônico de cada uma das 33 juntas do humanóide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum JointId {
    // --- Grupo Superior: 18 DOF (índices 0..18) ---
    TorsoYaw = 0,
    TorsoPitch = 1,
    TorsoRoll = 2,
    NeckYaw = 3,
    NeckPitch = 4,
    NeckRoll = 5,
    LeftShoulderPitch = 6,
    LeftShoulderRoll = 7,
    LeftShoulderYaw = 8,
    LeftElbowPitch = 9,
    LeftWristYaw = 10,
    LeftWristPitch = 11,
    RightShoulderPitch = 12,
    RightShoulderRoll = 13,
    RightShoulderYaw = 14,
    RightElbowPitch = 15,
    RightWristYaw = 16,
    RightWristPitch = 17,

    // --- Grupo Inferior: 15 DOF (índices 18..33) ---
    PelvisYaw = 18,
    PelvisPitch = 19,
    PelvisRoll = 20,
    LeftHipYaw = 21,
    LeftHipRoll = 22,
    LeftHipPitch = 23,
    LeftKneePitch = 24,
    LeftAnklePitch = 25,
    LeftAnkleRoll = 26,
    RightHipYaw = 27,
    RightHipRoll = 28,
    RightHipPitch = 29,
    RightKneePitch = 30,
    RightAnklePitch = 31,
    RightAnkleRoll = 32,
}

impl JointId {
    /// Lista ordenada de todos os 33 identificadores de junta.
    pub const ALL: [JointId; DOF_COUNT] = [
        Self::TorsoYaw,
        Self::TorsoPitch,
        Self::TorsoRoll,
        Self::NeckYaw,
        Self::NeckPitch,
        Self::NeckRoll,
        Self::LeftShoulderPitch,
        Self::LeftShoulderRoll,
        Self::LeftShoulderYaw,
        Self::LeftElbowPitch,
        Self::LeftWristYaw,
        Self::LeftWristPitch,
        Self::RightShoulderPitch,
        Self::RightShoulderRoll,
        Self::RightShoulderYaw,
        Self::RightElbowPitch,
        Self::RightWristYaw,
        Self::RightWristPitch,
        Self::PelvisYaw,
        Self::PelvisPitch,
        Self::PelvisRoll,
        Self::LeftHipYaw,
        Self::LeftHipRoll,
        Self::LeftHipPitch,
        Self::LeftKneePitch,
        Self::LeftAnklePitch,
        Self::LeftAnkleRoll,
        Self::RightHipYaw,
        Self::RightHipRoll,
        Self::RightHipPitch,
        Self::RightKneePitch,
        Self::RightAnklePitch,
        Self::RightAnkleRoll,
    ];

    /// Índice linear no barramento (`0..33`).
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Converte um índice linear (`0..33`) para `JointId`.
    pub const fn from_index(idx: usize) -> Option<Self> {
        if idx < DOF_COUNT {
            Some(Self::ALL[idx])
        } else {
            None
        }
    }

    /// Grupo lógico ao qual a junta pertence (18 superiores ou 15 inferiores).
    pub const fn group(self) -> ActuatorGroup {
        if (self as usize) < UPPER_DOF_COUNT {
            ActuatorGroup::UpperBody
        } else {
            ActuatorGroup::LowerBody
        }
    }

    /// Nome simbólico estável em `snake_case` para telemetria e diagnóstico.
    pub const fn name(self) -> &'static str {
        match self {
            Self::TorsoYaw => "torso_yaw",
            Self::TorsoPitch => "torso_pitch",
            Self::TorsoRoll => "torso_roll",
            Self::NeckYaw => "neck_yaw",
            Self::NeckPitch => "neck_pitch",
            Self::NeckRoll => "neck_roll",
            Self::LeftShoulderPitch => "left_shoulder_pitch",
            Self::LeftShoulderRoll => "left_shoulder_roll",
            Self::LeftShoulderYaw => "left_shoulder_yaw",
            Self::LeftElbowPitch => "left_elbow_pitch",
            Self::LeftWristYaw => "left_wrist_yaw",
            Self::LeftWristPitch => "left_wrist_pitch",
            Self::RightShoulderPitch => "right_shoulder_pitch",
            Self::RightShoulderRoll => "right_shoulder_roll",
            Self::RightShoulderYaw => "right_shoulder_yaw",
            Self::RightElbowPitch => "right_elbow_pitch",
            Self::RightWristYaw => "right_wrist_yaw",
            Self::RightWristPitch => "right_wrist_pitch",
            Self::PelvisYaw => "pelvis_yaw",
            Self::PelvisPitch => "pelvis_pitch",
            Self::PelvisRoll => "pelvis_roll",
            Self::LeftHipYaw => "left_hip_yaw",
            Self::LeftHipRoll => "left_hip_roll",
            Self::LeftHipPitch => "left_hip_pitch",
            Self::LeftKneePitch => "left_knee_pitch",
            Self::LeftAnklePitch => "left_ankle_pitch",
            Self::LeftAnkleRoll => "left_ankle_roll",
            Self::RightHipYaw => "right_hip_yaw",
            Self::RightHipRoll => "right_hip_roll",
            Self::RightHipPitch => "right_hip_pitch",
            Self::RightKneePitch => "right_knee_pitch",
            Self::RightAnklePitch => "right_ankle_pitch",
            Self::RightAnkleRoll => "right_ankle_roll",
        }
    }
}

/// Limites físicos de segurança aplicados pelo mestre antes da transmissão PDO.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct JointLimits {
    pub min_position_rad: f32,
    pub max_position_rad: f32,
    pub max_velocity_rad_s: f32,
    pub max_torque_nm: f32,
    pub max_temperature_c: f32,
}

/// Especificação completa de um escravo atuador no anel EtherCAT.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct JointSpec {
    pub id: JointId,
    /// Endereço de estação configurado no anel EtherCAT (`1..=33`).
    pub station_alias: u16,
    pub group: ActuatorGroup,
    pub limits: JointLimits,
}

/// Comando articular solicitado pelo runtime cognitivo ou controlador de trajetória.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct JointCommand {
    pub target_position_rad: f32,
    pub target_velocity_rad_s: f32,
    pub target_torque_nm: f32,
    pub mode: OperationMode,
}

impl Default for JointCommand {
    fn default() -> Self {
        Self {
            target_position_rad: 0.0,
            target_velocity_rad_s: 0.0,
            target_torque_nm: 0.0,
            mode: OperationMode::CyclicSynchronousPosition,
        }
    }
}

/// Telemetria articular lida em cada ciclo PDO de 1 kHz.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct JointFeedback {
    pub joint: JointId,
    pub state: Cia402State,
    pub position_rad: f32,
    pub velocity_rad_s: f32,
    pub torque_nm: f32,
    pub temperature_c: f32,
    pub error_code: u16,
}

impl JointFeedback {
    /// Cria uma telemetria inicial em repouso seguro para a junta informada.
    pub const fn initial(joint: JointId) -> Self {
        Self {
            joint,
            state: Cia402State::SwitchOnDisabled,
            position_rad: 0.0,
            velocity_rad_s: 0.0,
            torque_nm: 0.0,
            temperature_c: 28.0,
            error_code: 0,
        }
    }
}

/// Violações de segurança detectadas pelo mestre antes ou durante o ciclo PDO.
#[derive(Debug, Clone, Copy, PartialEq, Error, Serialize, Deserialize)]
pub enum SafetyViolation {
    #[error("comando não finito (NaN/Inf) na junta {joint:?}")]
    NonFiniteCommand { joint: JointId },
    #[error("posição alvo {value} rad fora dos limites [{min}, {max}] na junta {joint:?}")]
    PositionLimitExceeded {
        joint: JointId,
        value: f32,
        min: f32,
        max: f32,
    },
    #[error("velocidade alvo {value} rad/s excede o limite {limit} rad/s na junta {joint:?}")]
    VelocityLimitExceeded {
        joint: JointId,
        value: f32,
        limit: f32,
    },
    #[error("torque alvo {value} N·m excede o limite {limit} N·m na junta {joint:?}")]
    TorqueLimitExceeded {
        joint: JointId,
        value: f32,
        limit: f32,
    },
    #[error("temperatura {value} °C excede o limite térmico {limit} °C na junta {joint:?}")]
    OverTemperature {
        joint: JointId,
        value: f32,
        limit: f32,
    },
}

/// Mapa estático e determinístico dos 33 atuadores do humanóide.
#[derive(Debug, Clone, Copy)]
pub struct ActuatorMap {
    specs: [JointSpec; DOF_COUNT],
}

impl ActuatorMap {
    /// Constrói o mapa canônico de 33 DOF (18 superiores + 15 inferiores).
    pub const fn humanoid_33dof() -> Self {
        let mut specs = [JointSpec {
            id: JointId::TorsoYaw,
            station_alias: 1,
            group: ActuatorGroup::UpperBody,
            limits: JointLimits {
                min_position_rad: -1.5,
                max_position_rad: 1.5,
                max_velocity_rad_s: 6.0,
                max_torque_nm: 80.0,
                max_temperature_c: 85.0,
            },
        }; DOF_COUNT];

        let mut i = 0;
        while i < DOF_COUNT {
            let id = JointId::ALL[i];
            let limits = default_limits_for(id);
            specs[i] = JointSpec {
                id,
                station_alias: (i as u16) + 1,
                group: id.group(),
                limits,
            };
            i += 1;
        }
        Self { specs }
    }

    /// Retorna todas as 33 especificações de junta.
    pub const fn specs(&self) -> &[JointSpec; DOF_COUNT] {
        &self.specs
    }

    /// Retorna as 18 especificações do grupo superior.
    pub fn upper_body(&self) -> &[JointSpec] {
        &self.specs[..UPPER_DOF_COUNT]
    }

    /// Retorna as 15 especificações do grupo inferior.
    pub fn lower_body(&self) -> &[JointSpec] {
        &self.specs[UPPER_DOF_COUNT..]
    }

    /// Obtém a especificação de uma junta específica.
    pub const fn spec(&self, id: JointId) -> &JointSpec {
        &self.specs[id.index()]
    }

    /// Valida um comando articular contra os limites físicos da junta sem alocar memória.
    pub fn validate_command(&self, id: JointId, cmd: &JointCommand) -> Result<(), SafetyViolation> {
        let limits = self.specs[id.index()].limits;
        if !cmd.target_position_rad.is_finite()
            || !cmd.target_velocity_rad_s.is_finite()
            || !cmd.target_torque_nm.is_finite()
        {
            return Err(SafetyViolation::NonFiniteCommand { joint: id });
        }
        if cmd.target_position_rad < limits.min_position_rad
            || cmd.target_position_rad > limits.max_position_rad
        {
            return Err(SafetyViolation::PositionLimitExceeded {
                joint: id,
                value: cmd.target_position_rad,
                min: limits.min_position_rad,
                max: limits.max_position_rad,
            });
        }
        if cmd.target_velocity_rad_s.abs() > limits.max_velocity_rad_s {
            return Err(SafetyViolation::VelocityLimitExceeded {
                joint: id,
                value: cmd.target_velocity_rad_s,
                limit: limits.max_velocity_rad_s,
            });
        }
        if cmd.target_torque_nm.abs() > limits.max_torque_nm {
            return Err(SafetyViolation::TorqueLimitExceeded {
                joint: id,
                value: cmd.target_torque_nm,
                limit: limits.max_torque_nm,
            });
        }
        Ok(())
    }

    /// Valida todos os 33 comandos em lote antes da transmissão do quadro PDO.
    pub fn validate_all_commands(
        &self,
        commands: &[JointCommand; DOF_COUNT],
    ) -> Result<(), SafetyViolation> {
        for (idx, cmd) in commands.iter().enumerate() {
            self.validate_command(JointId::ALL[idx], cmd)?;
        }
        Ok(())
    }

    /// Verifica limites térmicos e de torque na telemetria recebida dos drives.
    pub fn validate_feedback(&self, feedback: &JointFeedback) -> Result<(), SafetyViolation> {
        let limits = self.specs[feedback.joint.index()].limits;
        if feedback.temperature_c > limits.max_temperature_c {
            return Err(SafetyViolation::OverTemperature {
                joint: feedback.joint,
                value: feedback.temperature_c,
                limit: limits.max_temperature_c,
            });
        }
        if feedback.torque_nm.abs() > limits.max_torque_nm {
            return Err(SafetyViolation::TorqueLimitExceeded {
                joint: feedback.joint,
                value: feedback.torque_nm,
                limit: limits.max_torque_nm,
            });
        }
        Ok(())
    }
}

impl Default for ActuatorMap {
    fn default() -> Self {
        Self::humanoid_33dof()
    }
}

const fn default_limits_for(id: JointId) -> JointLimits {
    match id {
        // Tronco: alto torque, amplitude moderada
        JointId::TorsoYaw | JointId::TorsoPitch | JointId::TorsoRoll => JointLimits {
            min_position_rad: -0.9,
            max_position_rad: 0.9,
            max_velocity_rad_s: 4.5,
            max_torque_nm: 120.0,
            max_temperature_c: 85.0,
        },
        // Pescoço: baixo torque, alta precisão
        JointId::NeckYaw | JointId::NeckPitch | JointId::NeckRoll => JointLimits {
            min_position_rad: -1.1,
            max_position_rad: 1.1,
            max_velocity_rad_s: 6.0,
            max_torque_nm: 18.0,
            max_temperature_c: 80.0,
        },
        // Ombros: grande amplitude
        JointId::LeftShoulderPitch
        | JointId::RightShoulderPitch
        | JointId::LeftShoulderRoll
        | JointId::RightShoulderRoll
        | JointId::LeftShoulderYaw
        | JointId::RightShoulderYaw => JointLimits {
            min_position_rad: -2.6,
            max_position_rad: 2.6,
            max_velocity_rad_s: 8.0,
            max_torque_nm: 65.0,
            max_temperature_c: 85.0,
        },
        // Cotovelos
        JointId::LeftElbowPitch | JointId::RightElbowPitch => JointLimits {
            min_position_rad: -2.4,
            max_position_rad: 0.2,
            max_velocity_rad_s: 9.0,
            max_torque_nm: 45.0,
            max_temperature_c: 85.0,
        },
        // Punhos
        JointId::LeftWristYaw
        | JointId::LeftWristPitch
        | JointId::RightWristYaw
        | JointId::RightWristPitch => JointLimits {
            min_position_rad: -1.6,
            max_position_rad: 1.6,
            max_velocity_rad_s: 10.0,
            max_torque_nm: 20.0,
            max_temperature_c: 80.0,
        },
        // Pelve
        JointId::PelvisYaw | JointId::PelvisPitch | JointId::PelvisRoll => JointLimits {
            min_position_rad: -0.7,
            max_position_rad: 0.7,
            max_velocity_rad_s: 5.0,
            max_torque_nm: 150.0,
            max_temperature_c: 85.0,
        },
        // Quadris
        JointId::LeftHipYaw
        | JointId::LeftHipRoll
        | JointId::LeftHipPitch
        | JointId::RightHipYaw
        | JointId::RightHipRoll
        | JointId::RightHipPitch => JointLimits {
            min_position_rad: -1.9,
            max_position_rad: 1.9,
            max_velocity_rad_s: 7.5,
            max_torque_nm: 180.0,
            max_temperature_c: 90.0,
        },
        // Joelhos
        JointId::LeftKneePitch | JointId::RightKneePitch => JointLimits {
            min_position_rad: -0.05,
            max_position_rad: 2.35,
            max_velocity_rad_s: 8.5,
            max_torque_nm: 200.0,
            max_temperature_c: 90.0,
        },
        // Tornozelos
        JointId::LeftAnklePitch
        | JointId::LeftAnkleRoll
        | JointId::RightAnklePitch
        | JointId::RightAnkleRoll => JointLimits {
            min_position_rad: -0.85,
            max_position_rad: 0.85,
            max_velocity_rad_s: 8.0,
            max_torque_nm: 110.0,
            max_temperature_c: 85.0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn actuator_map_has_18_upper_and_15_lower_unique_joints() {
        let map = ActuatorMap::humanoid_33dof();
        assert_eq!(map.specs().len(), 33);
        assert_eq!(map.upper_body().len(), 18);
        assert_eq!(map.lower_body().len(), 15);

        let mut names = HashSet::new();
        let mut aliases = HashSet::new();
        for (i, spec) in map.specs().iter().enumerate() {
            assert_eq!(spec.id.index(), i);
            assert!(names.insert(spec.id.name()));
            assert!(aliases.insert(spec.station_alias));
            if i < 18 {
                assert_eq!(spec.group, ActuatorGroup::UpperBody);
            } else {
                assert_eq!(spec.group, ActuatorGroup::LowerBody);
            }
        }
    }

    #[test]
    fn validate_command_blocks_out_of_bounds_values() {
        let map = ActuatorMap::humanoid_33dof();
        let ok = JointCommand {
            target_position_rad: 0.25,
            target_velocity_rad_s: 1.0,
            target_torque_nm: 10.0,
            mode: OperationMode::CyclicSynchronousPosition,
        };
        assert!(map
            .validate_command(
                JointId::LeftElbowPitch,
                &JointCommand {
                    target_position_rad: -0.5,
                    ..ok
                }
            )
            .is_ok());

        assert!(matches!(
            map.validate_command(
                JointId::NeckPitch,
                &JointCommand {
                    target_torque_nm: 99.0,
                    ..ok
                }
            ),
            Err(SafetyViolation::TorqueLimitExceeded { .. })
        ));
        assert!(matches!(
            map.validate_command(
                JointId::LeftKneePitch,
                &JointCommand {
                    target_position_rad: -1.0,
                    ..ok
                }
            ),
            Err(SafetyViolation::PositionLimitExceeded { .. })
        ));
        assert!(matches!(
            map.validate_command(
                JointId::TorsoYaw,
                &JointCommand {
                    target_velocity_rad_s: 50.0,
                    ..ok
                }
            ),
            Err(SafetyViolation::VelocityLimitExceeded { .. })
        ));
        assert!(matches!(
            map.validate_command(
                JointId::TorsoYaw,
                &JointCommand {
                    target_position_rad: f32::NAN,
                    ..ok
                }
            ),
            Err(SafetyViolation::NonFiniteCommand { .. })
        ));
    }
}
