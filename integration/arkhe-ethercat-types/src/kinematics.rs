//! Contrato canônico do modelo cinemático e dinâmico 33-DOF (18 superiores + 15 inferiores)
//! para descrição URDF/MJCF com validação determinística fail-closed contra
//! [`ActuatorMap`](crate::actuators::ActuatorMap) e [`arkhe_safety_mcu::SafetyLimits`].

use crate::actuators::{ActuatorGroup, ActuatorMap, JointId, JointLimits, DOF_COUNT};
use arkhe_safety_mcu::SafetyLimits;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Nome canônico do modelo cinemático/dinâmico do humanóide Arkhe 33-DOF.
pub const CANONICAL_MODEL_NAME: &str = "arkhe_humanoid_33dof";

/// Nome do elo raiz fixo na árvore cinemática (`base_link`).
pub const CANONICAL_ROOT_LINK: &str = "base_link";

/// Quantidade total de elos na árvore cinemática canônica (1 elo raiz + 33 elos atuados).
pub const CANONICAL_LINK_COUNT: usize = DOF_COUNT + 1;

/// Tolerância numérica estrita para paridade entre limites do modelo URDF/MJCF e do firmware MCU.
pub const LIMIT_PARITY_EPSILON: f64 = 1e-4;

/// Tensor de inércia simétrico 3x3 no referencial do centro de massa do elo (kg·m²).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct InertiaTensor {
    pub ixx: f64,
    pub ixy: f64,
    pub ixz: f64,
    pub iyy: f64,
    pub iyz: f64,
    pub izz: f64,
}

/// Propriedades inerciais de um corpo rígido do modelo 33-DOF.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct InertialSpec {
    /// Massa do elo em quilogramas (estritamente positiva e finita).
    pub mass_kg: f64,
    /// Posição do centro de massa `[x, y, z]` em metros no referencial do elo.
    pub origin_xyz: [f64; 3],
    /// Tensor de inércia no centro de massa (positivo definido e finito).
    pub inertia: InertiaTensor,
}

/// Primitiva geométrica de envoltório de colisão de um elo.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum CollisionGeometry {
    /// Paralelepípedo alinhado aos eixos `[sx, sy, sz]` em metros.
    Box { size_xyz: [f64; 3] },
    /// Cilindro com raio e comprimento em metros.
    Cylinder { radius_m: f64, length_m: f64 },
    /// Esfera com raio em metros.
    Sphere { radius_m: f64 },
}

/// Envoltório de colisão determinístico associado a um elo rígido.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CollisionEnvelope {
    /// Deslocamento `[x, y, z]` do envoltório em metros no referencial do elo.
    pub origin_xyz: [f64; 3],
    /// Primitiva geométrica de colisão com dimensões estritamente positivas.
    pub geometry: CollisionGeometry,
}

/// Especificação física de um elo rígido do modelo 33-DOF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkSpec {
    pub name: String,
    pub inertial: InertialSpec,
    pub collision: CollisionEnvelope,
}

/// Tipo cinemático de junta suportado pelo modelo canônico 33-DOF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KinematicJointType {
    /// Junta rotacional com limites físicos finitos (`revolute` em URDF, `hinge` em MJCF).
    Revolute,
}

/// Especificação cinemática e dinâmica de uma junta atuada do modelo 33-DOF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JointKinematicSpec {
    pub id: JointId,
    pub name: String,
    pub group: ActuatorGroup,
    pub joint_type: KinematicJointType,
    pub parent_link: String,
    pub child_link: String,
    pub origin_xyz: [f64; 3],
    pub axis: [f64; 3],
    pub limits: JointLimits,
    pub damping_nms_rad: f64,
    pub friction_nm: f64,
}

/// Modelo cinemático e dinâmico canônico de 33 DOF (18 superiores + 15 inferiores).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KinematicModel33Dof {
    pub name: String,
    pub root_link: String,
    pub links: Vec<LinkSpec>,
    pub joints: Vec<JointKinematicSpec>,
}

/// Erros fail-closed de validação estrutural, física e de paridade do modelo 33-DOF.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum ModelValidationError {
    #[error("FAIL_CLOSED: contagem de DOF inválida: esperado {expected}, encontrado {actual}")]
    DofCountMismatch { expected: usize, actual: usize },
    #[error(
        "FAIL_CLOSED: partição upper/lower inválida: esperado {expected_upper}/{expected_lower}, encontrado {actual_upper}/{actual_lower}"
    )]
    UpperLowerSplitMismatch {
        expected_upper: usize,
        expected_lower: usize,
        actual_upper: usize,
        actual_lower: usize,
    },
    #[error("FAIL_CLOSED: nome de junta divergente no índice {index}: esperado {expected:?}, encontrado {actual:?}")]
    JointNameMismatch {
        index: usize,
        expected: String,
        actual: String,
    },
    #[error("FAIL_CLOSED: índice de junta divergente para {joint:?}: esperado {expected}, encontrado {actual}")]
    JointIndexMismatch {
        joint: JointId,
        expected: usize,
        actual: usize,
    },
    #[error("FAIL_CLOSED: junta duplicada no modelo: {name:?}")]
    DuplicateJoint { name: String },
    #[error(
        "FAIL_CLOSED: elo raiz ausente ou inválido: esperado {expected:?}, encontrado {actual:?}"
    )]
    MissingRootLink { expected: String, actual: String },
    #[error("FAIL_CLOSED: elo referenciado pela junta {joint:?} não encontrado: {link:?}")]
    UnknownLinkReference { joint: String, link: String },
    #[error("FAIL_CLOSED: parâmetro não finito (NaN/Inf) em {context}: {field}")]
    NonFiniteParameter { context: String, field: String },
    #[error("FAIL_CLOSED: faixa de posição inválida na junta {joint:?}: [{min}, {max}] rad")]
    InvalidPositionRange { joint: String, min: f64, max: f64 },
    #[error("FAIL_CLOSED: limite de velocidade inválido na junta {joint:?}: {value} rad/s")]
    InvalidVelocityLimit { joint: String, value: f64 },
    #[error("FAIL_CLOSED: limite de torque inválido na junta {joint:?}: {value} N·m")]
    InvalidTorqueLimit { joint: String, value: f64 },
    #[error("FAIL_CLOSED: eixo articular inválido na junta {joint:?}: {axis:?}")]
    InvalidAxis { joint: String, axis: [f64; 3] },
    #[error(
        "FAIL_CLOSED: divergência de paridade de limite {field} na junta {joint:?}: esperado {expected}, encontrado {actual}"
    )]
    LimitParityMismatch {
        joint: String,
        field: &'static str,
        expected: f64,
        actual: f64,
    },
    #[error("FAIL_CLOSED: massa inválida no elo {link:?}: {mass_kg} kg")]
    InvalidMass { link: String, mass_kg: f64 },
    #[error("FAIL_CLOSED: tensor de inércia inválido no elo {link:?}: {reason}")]
    InvalidInertia { link: String, reason: String },
    #[error("FAIL_CLOSED: envoltório de colisão inválido no elo {link:?}: {reason}")]
    InvalidCollisionEnvelope { link: String, reason: String },
    #[error("FAIL_CLOSED: documento URDF/MJCF malformado: {reason}")]
    MalformedDocument { reason: String },
}

/// Contrato de validação determinística fail-closed para modelos cinemáticos/dinâmicos 33-DOF.
pub trait HumanoidModelValidator {
    /// Valida estrutura 33-DOF, propriedades físicas (massa/inércia/colisão) e paridade estrita
    /// contra o mapa de atuadores EtherCAT e os limites imutáveis do firmware `arkhe-safety-mcu`.
    fn validate_parity(
        &self,
        map: &ActuatorMap,
        mcu_limits: &[SafetyLimits; DOF_COUNT],
    ) -> Result<(), ModelValidationError>;
}
