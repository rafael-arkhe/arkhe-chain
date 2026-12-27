//! Contratos públicos de paridade cinemática e dinâmica entre os modelos canônicos
//! URDF (`docs/humanoid/models/humanoid_33dof.urdf`), MJCF
//! (`docs/humanoid/models/humanoid_33dof.mjcf`) e [`crate::ActuatorMap::humanoid_33dof`].

use crate::actuators::ActuatorMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Caminho relativo canônico do modelo URDF de 33 DOF na raiz do repositório.
pub const CANONICAL_URDF_REL_PATH: &str = "docs/humanoid/models/humanoid_33dof.urdf";

/// Caminho relativo canônico do modelo MJCF de 33 DOF na raiz do repositório.
pub const CANONICAL_MJCF_REL_PATH: &str = "docs/humanoid/models/humanoid_33dof.mjcf";

/// Conteúdo versionado do modelo URDF canônico de 33 DOF.
pub const CANONICAL_HUMANOID_33DOF_URDF: &str =
    include_str!("../../../docs/humanoid/models/humanoid_33dof.urdf");

/// Conteúdo versionado do modelo MJCF canônico de 33 DOF.
pub const CANONICAL_HUMANOID_33DOF_MJCF: &str =
    include_str!("../../../docs/humanoid/models/humanoid_33dof.mjcf");

/// Formato de descrição cinemática e dinâmica suportado pelo validador.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ModelFormat {
    Urdf,
    Mjcf,
}

/// Especificação inercial de um corpo/link da árvore cinemática.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkInertialSpec {
    pub name: String,
    pub mass_kg: f64,
    pub diagonal_inertia_kg_m2: [f64; 3],
}

/// Especificação cinemática e de limites físicos de uma junta revoluta.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KinematicJointSpec {
    pub name: String,
    pub parent_link: String,
    pub child_link: String,
    pub axis: [f64; 3],
    pub min_position_rad: f64,
    pub max_position_rad: f64,
    pub max_velocity_rad_s: f64,
    pub max_torque_nm: f64,
}

/// Representação canônica extraída de um modelo URDF ou MJCF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KinematicModelSpec {
    pub model_name: String,
    pub format: ModelFormat,
    pub root_link: String,
    pub links: Vec<LinkInertialSpec>,
    pub joints: Vec<KinematicJointSpec>,
}

/// Violação determinística de paridade entre URDF, MJCF e `ActuatorMap::humanoid_33dof()`.
#[derive(Debug, Clone, PartialEq, Error, Serialize, Deserialize)]
pub enum ParityViolation {
    #[error("erro de análise no modelo {format:?}: {detail}")]
    ParseError { format: ModelFormat, detail: String },

    #[error(
        "quantidade de juntas inválida em {format:?}: esperado {expected}, encontrado {actual}"
    )]
    JointCountMismatch {
        format: ModelFormat,
        expected: usize,
        actual: usize,
    },

    #[error("junta duplicada '{joint}' no modelo {format:?}")]
    DuplicateJoint { format: ModelFormat, joint: String },

    #[error("junta canônica ausente '{joint}' no modelo {format:?}")]
    MissingCanonicalJoint { format: ModelFormat, joint: String },

    #[error("junta fora do catálogo canônico '{joint}' no modelo {format:?}")]
    UnknownJoint { format: ModelFormat, joint: String },

    #[error("link duplicado '{link}' no modelo {format:?}")]
    DuplicateLink { format: ModelFormat, link: String },

    #[error("link '{link}' referenciado pela junta '{joint}' não foi declarado em {format:?}")]
    MissingLink {
        format: ModelFormat,
        joint: String,
        link: String,
    },

    #[error("inércia ou massa inválida no link '{link}' em {format:?}: {detail}")]
    InvalidInertial {
        format: ModelFormat,
        link: String,
        detail: String,
    },

    #[error("eixo articular inválido {axis:?} na junta '{joint}' em {format:?}")]
    InvalidAxis {
        format: ModelFormat,
        joint: String,
        axis: [f64; 3],
    },

    #[error("árvore cinemática inválida (ciclo ou desconexão) em {format:?}: {detail}")]
    CycleOrDisconnectedTree { format: ModelFormat, detail: String },

    #[error("divergência de topologia pai/filho na junta '{joint}': URDF ({urdf_parent} -> {urdf_child}) != MJCF ({mjcf_parent} -> {mjcf_child})")]
    KinematicTreeMismatch {
        joint: String,
        urdf_parent: String,
        urdf_child: String,
        mjcf_parent: String,
        mjcf_child: String,
    },

    #[error("divergência de eixo na junta '{joint}': URDF {urdf_axis:?} != MJCF {mjcf_axis:?}")]
    AxisMismatch {
        joint: String,
        urdf_axis: [f64; 3],
        mjcf_axis: [f64; 3],
    },

    #[error("divergência inercial no link '{link}' campo '{field}': URDF {urdf_value} != MJCF {mjcf_value}")]
    InertialMismatch {
        link: String,
        field: String,
        urdf_value: f64,
        mjcf_value: f64,
    },

    #[error("divergência de limite '{field}' na junta '{joint}' em {format:?}: esperado {expected}, encontrado {actual}")]
    LimitMismatch {
        format: ModelFormat,
        joint: String,
        field: String,
        expected: f64,
        actual: f64,
    },

    #[error("divergência de limite '{field}' entre URDF ({urdf_value}) e MJCF ({mjcf_value}) na junta '{joint}'")]
    CrossModelLimitMismatch {
        joint: String,
        field: String,
        urdf_value: f64,
        mjcf_value: f64,
    },
}

/// Contrato de validação determinística de paridade entre especificações cinemáticas e o mapa de atuadores.
pub trait KinematicParityValidator {
    /// Valida a paridade completa entre o modelo URDF, o modelo MJCF e o `ActuatorMap` canônico.
    fn validate_pair(
        &self,
        urdf: &KinematicModelSpec,
        mjcf: &KinematicModelSpec,
        actuator_map: &ActuatorMap,
    ) -> Result<(), Vec<ParityViolation>>;
}
