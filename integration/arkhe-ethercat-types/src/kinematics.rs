//! Contrato e implementação canônica do modelo cinemático e dinâmico 33-DOF
//! (18 superiores + 15 inferiores) para descrição URDF/MJCF com validação
//! determinística fail-closed contra [`ActuatorMap`](crate::actuators::ActuatorMap)
//! e [`arkhe_safety_mcu::SafetyLimits`].

use crate::actuators::{
    ActuatorGroup, ActuatorMap, JointId, JointLimits, JointSpec, DOF_COUNT, LOWER_DOF_COUNT,
    UPPER_DOF_COUNT,
};
use arkhe_safety_core::CANONICAL_JOINT_ACTUATOR_IDS;
use arkhe_safety_mcu::SafetyLimits;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use thiserror::Error;

/// Nome canônico do modelo cinemático/dinâmico do humanóide Arkhe 33-DOF.
pub const CANONICAL_MODEL_NAME: &str = "arkhe_humanoid_33dof";

/// Nome do elo raiz fixo na árvore cinemática (`base_link`).
pub const CANONICAL_ROOT_LINK: &str = "base_link";

/// Quantidade total de elos na árvore cinemática canônica (1 elo raiz + 33 elos atuados).
pub const CANONICAL_LINK_COUNT: usize = DOF_COUNT + 1;

/// Tolerância numérica estrita para paridade entre limites do modelo URDF/MJCF e do firmware MCU.
pub const LIMIT_PARITY_EPSILON: f64 = 1e-4;

/// Tolerância para norma unitária de eixo articular.
const AXIS_UNIT_EPSILON: f64 = 1e-4;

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

impl InertiaTensor {
    /// Calcula o tensor de inércia analítico de um sólido primitivo homogêneo.
    pub fn from_geometry(mass_kg: f64, geometry: CollisionGeometry) -> Self {
        match geometry {
            CollisionGeometry::Box {
                size_xyz: [sx, sy, sz],
            } => Self {
                ixx: mass_kg * (sy * sy + sz * sz) / 12.0,
                ixy: 0.0,
                ixz: 0.0,
                iyy: mass_kg * (sx * sx + sz * sz) / 12.0,
                iyz: 0.0,
                izz: mass_kg * (sx * sx + sy * sy) / 12.0,
            },
            CollisionGeometry::Cylinder { radius_m, length_m } => {
                let i_radial = mass_kg * (3.0 * radius_m * radius_m + length_m * length_m) / 12.0;
                let i_axial = 0.5 * mass_kg * radius_m * radius_m;
                Self {
                    ixx: i_radial,
                    ixy: 0.0,
                    ixz: 0.0,
                    iyy: i_radial,
                    iyz: 0.0,
                    izz: i_axial,
                }
            }
            CollisionGeometry::Sphere { radius_m } => {
                let i_sphere = 0.4 * mass_kg * radius_m * radius_m;
                Self {
                    ixx: i_sphere,
                    ixy: 0.0,
                    ixz: 0.0,
                    iyy: i_sphere,
                    iyz: 0.0,
                    izz: i_sphere,
                }
            }
        }
    }

    /// Valida positividade definida, finitude e desigualdade triangular do tensor de inércia.
    pub fn validate(&self, link_name: &str) -> Result<(), ModelValidationError> {
        let components = [
            ("ixx", self.ixx),
            ("ixy", self.ixy),
            ("ixz", self.ixz),
            ("iyy", self.iyy),
            ("iyz", self.iyz),
            ("izz", self.izz),
        ];
        for (field, val) in components {
            if !val.is_finite() {
                return Err(ModelValidationError::NonFiniteParameter {
                    context: format!("elo {link_name}"),
                    field: field.to_string(),
                });
            }
        }
        if self.ixx <= 0.0 || self.iyy <= 0.0 || self.izz <= 0.0 {
            return Err(ModelValidationError::InvalidInertia {
                link: link_name.to_string(),
                reason: format!(
                    "diagonal principal deve ser estritamente positiva (ixx={}, iyy={}, izz={})",
                    self.ixx, self.iyy, self.izz
                ),
            });
        }
        let tol = 1e-9;
        if self.ixx + self.iyy + tol < self.izz
            || self.ixx + self.izz + tol < self.iyy
            || self.iyy + self.izz + tol < self.ixx
        {
            return Err(ModelValidationError::InvalidInertia {
                link: link_name.to_string(),
                reason: format!(
                    "violação da desigualdade triangular (ixx={}, iyy={}, izz={})",
                    self.ixx, self.iyy, self.izz
                ),
            });
        }
        // Critério de Sylvester para matriz simétrica 3x3 positiva definida.
        let m2 = self.ixx * self.iyy - self.ixy * self.ixy;
        let det = self.ixx * (self.iyy * self.izz - self.iyz * self.iyz)
            - self.ixy * (self.ixy * self.izz - self.iyz * self.ixz)
            + self.ixz * (self.ixy * self.iyz - self.iyy * self.ixz);
        if m2 <= 0.0 || det <= 0.0 {
            return Err(ModelValidationError::InvalidInertia {
                link: link_name.to_string(),
                reason: format!("tensor não é positivo definido (m2={m2}, det={det})"),
            });
        }
        Ok(())
    }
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

impl CollisionGeometry {
    /// Valida que todas as dimensões geométricas são finitas e estritamente positivas.
    pub fn validate(&self, link_name: &str) -> Result<(), ModelValidationError> {
        match *self {
            Self::Box { size_xyz } => {
                for (axis, dim) in ["x", "y", "z"].into_iter().zip(size_xyz) {
                    if !dim.is_finite() {
                        return Err(ModelValidationError::NonFiniteParameter {
                            context: format!("colisão do elo {link_name}"),
                            field: format!("box.size_{axis}"),
                        });
                    }
                    if dim <= 0.0 {
                        return Err(ModelValidationError::InvalidCollisionEnvelope {
                            link: link_name.to_string(),
                            reason: format!("dimensão box.{axis} inválida: {dim}"),
                        });
                    }
                }
            }
            Self::Cylinder { radius_m, length_m } => {
                if !radius_m.is_finite() || !length_m.is_finite() {
                    return Err(ModelValidationError::NonFiniteParameter {
                        context: format!("colisão do elo {link_name}"),
                        field: "cylinder".to_string(),
                    });
                }
                if radius_m <= 0.0 || length_m <= 0.0 {
                    return Err(ModelValidationError::InvalidCollisionEnvelope {
                        link: link_name.to_string(),
                        reason: format!(
                            "dimensões de cilindro inválidas (radius={radius_m}, length={length_m})"
                        ),
                    });
                }
            }
            Self::Sphere { radius_m } => {
                if !radius_m.is_finite() {
                    return Err(ModelValidationError::NonFiniteParameter {
                        context: format!("colisão do elo {link_name}"),
                        field: "sphere.radius".to_string(),
                    });
                }
                if radius_m <= 0.0 {
                    return Err(ModelValidationError::InvalidCollisionEnvelope {
                        link: link_name.to_string(),
                        reason: format!("raio de esfera inválido: {radius_m}"),
                    });
                }
            }
        }
        Ok(())
    }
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

/// Representação normalizada de um elo extraído pelo parser único URDF/MJCF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedLinkSpec {
    pub name: String,
    pub mass_kg: f64,
    pub inertial_origin_xyz: [f64; 3],
    pub inertia: InertiaTensor,
    pub collision: Option<CollisionEnvelope>,
}

/// Representação normalizada de uma junta revoluta/hinge extraída pelo parser único URDF/MJCF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedJointSpec {
    pub name: String,
    pub parent_link: String,
    pub child_link: String,
    pub origin_xyz: [f64; 3],
    pub axis: [f64; 3],
    pub min_position_rad: f64,
    pub max_position_rad: f64,
    pub max_velocity_rad_s: f64,
    pub max_torque_nm: f64,
    pub damping_nms_rad: f64,
    pub friction_nm: f64,
}

/// Modelo cinemático 33-DOF parseado por uma única fonte XML (URDF ou MJCF),
/// indexado em `BTreeMap` para consultas determinísticas sem buscas lineares aninhadas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedKinematicModel33Dof {
    pub model_name: String,
    pub root_link: String,
    pub links: Vec<ParsedLinkSpec>,
    pub joints: Vec<ParsedJointSpec>,
    pub link_indices: BTreeMap<String, usize>,
    pub joint_indices: BTreeMap<String, usize>,
}

/// Tabela canônica de invariantes de paridade para as 33 juntas em índice fixo
/// `[JointSpec; DOF_COUNT]` e mapa ordenado `BTreeMap<&'static str, usize>` ($O(V)$).
#[derive(Debug, Clone, PartialEq)]
pub struct KinematicParityInvariants {
    canonical_specs: [JointSpec; DOF_COUNT],
    index_by_name: BTreeMap<&'static str, usize>,
}

impl KinematicParityInvariants {
    /// Constrói a tabela de invariantes de paridade a partir de um [`ActuatorMap`] em $O(V \log V)$.
    pub fn from_actuator_map(map: &ActuatorMap) -> Self {
        let canonical_specs = *map.specs();
        let mut index_by_name = BTreeMap::new();
        for (idx, spec) in canonical_specs.iter().enumerate() {
            index_by_name.insert(spec.id.name(), idx);
        }
        Self {
            canonical_specs,
            index_by_name,
        }
    }

    /// Constrói a tabela canônica para [`ActuatorMap::humanoid_33dof`].
    pub fn canonical() -> Self {
        Self::from_actuator_map(&ActuatorMap::humanoid_33dof())
    }

    /// Retorna o arranjo fixo de 33 especificações de atuadores.
    pub const fn specs(&self) -> &[JointSpec; DOF_COUNT] {
        &self.canonical_specs
    }

    /// Consulta a especificação de uma junta pelo nome canônico sem varredura linear.
    pub fn spec_by_name(&self, name: &str) -> Option<&JointSpec> {
        self.index_by_name
            .get(name)
            .map(|&idx| &self.canonical_specs[idx])
    }

    /// Resolve o [`JointId`] canônico pelo nome da junta sem varredura linear.
    pub fn joint_id_by_name(&self, name: &str) -> Option<JointId> {
        self.index_by_name
            .get(name)
            .copied()
            .and_then(JointId::from_index)
    }
}

/// Valida integridade da árvore cinemática (grau de entrada, aciclicidade e conectividade)
/// em $O(V + E)$ usando índice ordenado e arranjo fixo `[u8; CANONICAL_LINK_COUNT]`.
pub fn validate_kinematic_tree_acyclicity<'a, I>(
    unique_link_names: &[&'a str],
    root_link: &str,
    edges: I,
) -> Result<(), String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let node_count = unique_link_names.len();
    let mut link_index: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, &name) in unique_link_names.iter().enumerate() {
        link_index.insert(name, idx);
    }

    let Some(&root_idx) = link_index.get(root_link) else {
        return Err(format!("link raiz '{root_link}' não declarado"));
    };

    let mut adjacency: Vec<Vec<usize>> = vec![Vec::new(); node_count];
    let mut in_degree_fixed = [0u8; CANONICAL_LINK_COUNT];
    let mut in_degree_extra: Vec<u8> = if node_count > CANONICAL_LINK_COUNT {
        vec![0u8; node_count]
    } else {
        Vec::new()
    };

    for (parent, child) in edges {
        if let (Some(&p_idx), Some(&c_idx)) = (link_index.get(parent), link_index.get(child)) {
            adjacency[p_idx].push(c_idx);
            if node_count <= CANONICAL_LINK_COUNT {
                in_degree_fixed[c_idx] = in_degree_fixed[c_idx].saturating_add(1);
            } else {
                in_degree_extra[c_idx] = in_degree_extra[c_idx].saturating_add(1);
            }
        }
    }

    let in_degree: &[u8] = if node_count <= CANONICAL_LINK_COUNT {
        &in_degree_fixed[..node_count]
    } else {
        &in_degree_extra[..node_count]
    };

    for (idx, &deg) in in_degree.iter().enumerate() {
        let link_name = unique_link_names[idx];
        if idx == root_idx {
            if deg != 0 {
                return Err(format!(
                    "link raiz '{link_name}' possui grau de entrada {deg} (esperado 0)"
                ));
            }
        } else if deg != 1 {
            return Err(format!(
                "link '{link_name}' possui grau de entrada {deg} (esperado 1)"
            ));
        }
    }

    let mut color_fixed = [0u8; CANONICAL_LINK_COUNT];
    let mut color_extra: Vec<u8> = if node_count > CANONICAL_LINK_COUNT {
        vec![0u8; node_count]
    } else {
        Vec::new()
    };
    let color: &mut [u8] = if node_count <= CANONICAL_LINK_COUNT {
        &mut color_fixed[..node_count]
    } else {
        &mut color_extra[..node_count]
    };

    let mut stack: Vec<(usize, usize)> = Vec::with_capacity(node_count);
    color[root_idx] = 1;
    stack.push((root_idx, 0));
    let mut visited_count = 1usize;

    while let Some((node, edge_idx)) = stack.pop() {
        if edge_idx < adjacency[node].len() {
            let child = adjacency[node][edge_idx];
            stack.push((node, edge_idx + 1));
            if color[child] == 0 {
                color[child] = 1;
                visited_count += 1;
                stack.push((child, 0));
            } else {
                return Err(format!(
                    "ciclo detectado envolvendo o link '{}'",
                    unique_link_names[child]
                ));
            }
        } else {
            color[node] = 2;
        }
    }

    if visited_count != node_count {
        return Err(format!(
            "árvore desconexa: alcançados {visited_count} de {node_count} links a partir de '{root_link}'"
        ));
    }

    Ok(())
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

struct CanonicalJointTopology {
    id: JointId,
    parent_link: &'static str,
    child_link: &'static str,
    origin_xyz: [f64; 3],
    axis: [f64; 3],
    child_mass_kg: f64,
    child_com_xyz: [f64; 3],
    child_geometry: CollisionGeometry,
    damping_nms_rad: f64,
    friction_nm: f64,
}

const CANONICAL_TOPOLOGY: [CanonicalJointTopology; DOF_COUNT] = [
    // --- Grupo Superior: 18 DOF (índices 0..18) ---
    CanonicalJointTopology {
        id: JointId::TorsoYaw,
        parent_link: CANONICAL_ROOT_LINK,
        child_link: "torso_yaw_link",
        origin_xyz: [0.0, 0.0, 0.08],
        axis: [0.0, 0.0, 1.0],
        child_mass_kg: 1.8,
        child_com_xyz: [0.0, 0.0, 0.03],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.09,
            length_m: 0.06,
        },
        damping_nms_rad: 1.5,
        friction_nm: 0.4,
    },
    CanonicalJointTopology {
        id: JointId::TorsoPitch,
        parent_link: "torso_yaw_link",
        child_link: "torso_pitch_link",
        origin_xyz: [0.0, 0.0, 0.06],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 1.8,
        child_com_xyz: [0.0, 0.0, 0.03],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.09,
            length_m: 0.06,
        },
        damping_nms_rad: 1.5,
        friction_nm: 0.4,
    },
    CanonicalJointTopology {
        id: JointId::TorsoRoll,
        parent_link: "torso_pitch_link",
        child_link: "torso_link",
        origin_xyz: [0.0, 0.0, 0.06],
        axis: [1.0, 0.0, 0.0],
        child_mass_kg: 12.5,
        child_com_xyz: [0.0, 0.0, 0.16],
        child_geometry: CollisionGeometry::Box {
            size_xyz: [0.22, 0.34, 0.34],
        },
        damping_nms_rad: 2.0,
        friction_nm: 0.5,
    },
    CanonicalJointTopology {
        id: JointId::NeckYaw,
        parent_link: "torso_link",
        child_link: "neck_yaw_link",
        origin_xyz: [0.0, 0.0, 0.34],
        axis: [0.0, 0.0, 1.0],
        child_mass_kg: 0.5,
        child_com_xyz: [0.0, 0.0, 0.02],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.045,
            length_m: 0.04,
        },
        damping_nms_rad: 0.4,
        friction_nm: 0.1,
    },
    CanonicalJointTopology {
        id: JointId::NeckPitch,
        parent_link: "neck_yaw_link",
        child_link: "neck_pitch_link",
        origin_xyz: [0.0, 0.0, 0.04],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 0.5,
        child_com_xyz: [0.0, 0.0, 0.02],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.045,
            length_m: 0.04,
        },
        damping_nms_rad: 0.4,
        friction_nm: 0.1,
    },
    CanonicalJointTopology {
        id: JointId::NeckRoll,
        parent_link: "neck_pitch_link",
        child_link: "head_link",
        origin_xyz: [0.0, 0.0, 0.04],
        axis: [1.0, 0.0, 0.0],
        child_mass_kg: 3.2,
        child_com_xyz: [0.0, 0.0, 0.09],
        child_geometry: CollisionGeometry::Sphere { radius_m: 0.105 },
        damping_nms_rad: 0.5,
        friction_nm: 0.1,
    },
    CanonicalJointTopology {
        id: JointId::LeftShoulderPitch,
        parent_link: "torso_link",
        child_link: "left_shoulder_pitch_link",
        origin_xyz: [0.0, 0.21, 0.27],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 0.9,
        child_com_xyz: [0.0, 0.02, 0.0],
        child_geometry: CollisionGeometry::Sphere { radius_m: 0.055 },
        damping_nms_rad: 0.8,
        friction_nm: 0.2,
    },
    CanonicalJointTopology {
        id: JointId::LeftShoulderRoll,
        parent_link: "left_shoulder_pitch_link",
        child_link: "left_shoulder_roll_link",
        origin_xyz: [0.0, 0.04, 0.0],
        axis: [1.0, 0.0, 0.0],
        child_mass_kg: 0.8,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Sphere { radius_m: 0.05 },
        damping_nms_rad: 0.8,
        friction_nm: 0.2,
    },
    CanonicalJointTopology {
        id: JointId::LeftShoulderYaw,
        parent_link: "left_shoulder_roll_link",
        child_link: "left_upper_arm_link",
        origin_xyz: [0.0, 0.0, -0.05],
        axis: [0.0, 0.0, 1.0],
        child_mass_kg: 2.2,
        child_com_xyz: [0.0, 0.0, -0.14],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.048,
            length_m: 0.28,
        },
        damping_nms_rad: 0.8,
        friction_nm: 0.2,
    },
    CanonicalJointTopology {
        id: JointId::LeftElbowPitch,
        parent_link: "left_upper_arm_link",
        child_link: "left_forearm_link",
        origin_xyz: [0.0, 0.0, -0.28],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 1.6,
        child_com_xyz: [0.0, 0.0, -0.12],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.042,
            length_m: 0.24,
        },
        damping_nms_rad: 0.6,
        friction_nm: 0.15,
    },
    CanonicalJointTopology {
        id: JointId::LeftWristYaw,
        parent_link: "left_forearm_link",
        child_link: "left_wrist_yaw_link",
        origin_xyz: [0.0, 0.0, -0.24],
        axis: [0.0, 0.0, 1.0],
        child_mass_kg: 0.4,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.032,
            length_m: 0.04,
        },
        damping_nms_rad: 0.3,
        friction_nm: 0.08,
    },
    CanonicalJointTopology {
        id: JointId::LeftWristPitch,
        parent_link: "left_wrist_yaw_link",
        child_link: "left_hand_link",
        origin_xyz: [0.0, 0.0, -0.04],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 0.65,
        child_com_xyz: [0.0, 0.0, -0.06],
        child_geometry: CollisionGeometry::Box {
            size_xyz: [0.08, 0.04, 0.12],
        },
        damping_nms_rad: 0.3,
        friction_nm: 0.08,
    },
    CanonicalJointTopology {
        id: JointId::RightShoulderPitch,
        parent_link: "torso_link",
        child_link: "right_shoulder_pitch_link",
        origin_xyz: [0.0, -0.21, 0.27],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 0.9,
        child_com_xyz: [0.0, -0.02, 0.0],
        child_geometry: CollisionGeometry::Sphere { radius_m: 0.055 },
        damping_nms_rad: 0.8,
        friction_nm: 0.2,
    },
    CanonicalJointTopology {
        id: JointId::RightShoulderRoll,
        parent_link: "right_shoulder_pitch_link",
        child_link: "right_shoulder_roll_link",
        origin_xyz: [0.0, -0.04, 0.0],
        axis: [1.0, 0.0, 0.0],
        child_mass_kg: 0.8,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Sphere { radius_m: 0.05 },
        damping_nms_rad: 0.8,
        friction_nm: 0.2,
    },
    CanonicalJointTopology {
        id: JointId::RightShoulderYaw,
        parent_link: "right_shoulder_roll_link",
        child_link: "right_upper_arm_link",
        origin_xyz: [0.0, 0.0, -0.05],
        axis: [0.0, 0.0, 1.0],
        child_mass_kg: 2.2,
        child_com_xyz: [0.0, 0.0, -0.14],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.048,
            length_m: 0.28,
        },
        damping_nms_rad: 0.8,
        friction_nm: 0.2,
    },
    CanonicalJointTopology {
        id: JointId::RightElbowPitch,
        parent_link: "right_upper_arm_link",
        child_link: "right_forearm_link",
        origin_xyz: [0.0, 0.0, -0.28],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 1.6,
        child_com_xyz: [0.0, 0.0, -0.12],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.042,
            length_m: 0.24,
        },
        damping_nms_rad: 0.6,
        friction_nm: 0.15,
    },
    CanonicalJointTopology {
        id: JointId::RightWristYaw,
        parent_link: "right_forearm_link",
        child_link: "right_wrist_yaw_link",
        origin_xyz: [0.0, 0.0, -0.24],
        axis: [0.0, 0.0, 1.0],
        child_mass_kg: 0.4,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.032,
            length_m: 0.04,
        },
        damping_nms_rad: 0.3,
        friction_nm: 0.08,
    },
    CanonicalJointTopology {
        id: JointId::RightWristPitch,
        parent_link: "right_wrist_yaw_link",
        child_link: "right_hand_link",
        origin_xyz: [0.0, 0.0, -0.04],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 0.65,
        child_com_xyz: [0.0, 0.0, -0.06],
        child_geometry: CollisionGeometry::Box {
            size_xyz: [0.08, 0.04, 0.12],
        },
        damping_nms_rad: 0.3,
        friction_nm: 0.08,
    },
    // --- Grupo Inferior: 15 DOF (índices 18..33) ---
    CanonicalJointTopology {
        id: JointId::PelvisYaw,
        parent_link: CANONICAL_ROOT_LINK,
        child_link: "pelvis_yaw_link",
        origin_xyz: [0.0, 0.0, -0.06],
        axis: [0.0, 0.0, 1.0],
        child_mass_kg: 2.0,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.095,
            length_m: 0.05,
        },
        damping_nms_rad: 2.0,
        friction_nm: 0.5,
    },
    CanonicalJointTopology {
        id: JointId::PelvisPitch,
        parent_link: "pelvis_yaw_link",
        child_link: "pelvis_pitch_link",
        origin_xyz: [0.0, 0.0, -0.04],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 2.0,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.095,
            length_m: 0.05,
        },
        damping_nms_rad: 2.0,
        friction_nm: 0.5,
    },
    CanonicalJointTopology {
        id: JointId::PelvisRoll,
        parent_link: "pelvis_pitch_link",
        child_link: "pelvis_link",
        origin_xyz: [0.0, 0.0, -0.04],
        axis: [1.0, 0.0, 0.0],
        child_mass_kg: 6.5,
        child_com_xyz: [0.0, 0.0, -0.04],
        child_geometry: CollisionGeometry::Box {
            size_xyz: [0.20, 0.30, 0.12],
        },
        damping_nms_rad: 2.2,
        friction_nm: 0.6,
    },
    CanonicalJointTopology {
        id: JointId::LeftHipYaw,
        parent_link: "pelvis_link",
        child_link: "left_hip_yaw_link",
        origin_xyz: [0.0, 0.11, -0.06],
        axis: [0.0, 0.0, 1.0],
        child_mass_kg: 1.4,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Sphere { radius_m: 0.065 },
        damping_nms_rad: 2.0,
        friction_nm: 0.5,
    },
    CanonicalJointTopology {
        id: JointId::LeftHipRoll,
        parent_link: "left_hip_yaw_link",
        child_link: "left_hip_roll_link",
        origin_xyz: [0.0, 0.0, -0.04],
        axis: [1.0, 0.0, 0.0],
        child_mass_kg: 1.4,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Sphere { radius_m: 0.065 },
        damping_nms_rad: 2.0,
        friction_nm: 0.5,
    },
    CanonicalJointTopology {
        id: JointId::LeftHipPitch,
        parent_link: "left_hip_roll_link",
        child_link: "left_thigh_link",
        origin_xyz: [0.0, 0.0, -0.04],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 6.2,
        child_com_xyz: [0.0, 0.0, -0.20],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.072,
            length_m: 0.40,
        },
        damping_nms_rad: 2.5,
        friction_nm: 0.6,
    },
    CanonicalJointTopology {
        id: JointId::LeftKneePitch,
        parent_link: "left_thigh_link",
        child_link: "left_shin_link",
        origin_xyz: [0.0, 0.0, -0.40],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 3.8,
        child_com_xyz: [0.0, 0.0, -0.19],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.058,
            length_m: 0.38,
        },
        damping_nms_rad: 2.5,
        friction_nm: 0.6,
    },
    CanonicalJointTopology {
        id: JointId::LeftAnklePitch,
        parent_link: "left_shin_link",
        child_link: "left_ankle_pitch_link",
        origin_xyz: [0.0, 0.0, -0.38],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 0.7,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Sphere { radius_m: 0.045 },
        damping_nms_rad: 1.2,
        friction_nm: 0.3,
    },
    CanonicalJointTopology {
        id: JointId::LeftAnkleRoll,
        parent_link: "left_ankle_pitch_link",
        child_link: "left_foot_link",
        origin_xyz: [0.0, 0.0, -0.04],
        axis: [1.0, 0.0, 0.0],
        child_mass_kg: 1.3,
        child_com_xyz: [0.04, 0.0, -0.02],
        child_geometry: CollisionGeometry::Box {
            size_xyz: [0.24, 0.11, 0.045],
        },
        damping_nms_rad: 1.2,
        friction_nm: 0.3,
    },
    CanonicalJointTopology {
        id: JointId::RightHipYaw,
        parent_link: "pelvis_link",
        child_link: "right_hip_yaw_link",
        origin_xyz: [0.0, -0.11, -0.06],
        axis: [0.0, 0.0, 1.0],
        child_mass_kg: 1.4,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Sphere { radius_m: 0.065 },
        damping_nms_rad: 2.0,
        friction_nm: 0.5,
    },
    CanonicalJointTopology {
        id: JointId::RightHipRoll,
        parent_link: "right_hip_yaw_link",
        child_link: "right_hip_roll_link",
        origin_xyz: [0.0, 0.0, -0.04],
        axis: [1.0, 0.0, 0.0],
        child_mass_kg: 1.4,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Sphere { radius_m: 0.065 },
        damping_nms_rad: 2.0,
        friction_nm: 0.5,
    },
    CanonicalJointTopology {
        id: JointId::RightHipPitch,
        parent_link: "right_hip_roll_link",
        child_link: "right_thigh_link",
        origin_xyz: [0.0, 0.0, -0.04],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 6.2,
        child_com_xyz: [0.0, 0.0, -0.20],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.072,
            length_m: 0.40,
        },
        damping_nms_rad: 2.5,
        friction_nm: 0.6,
    },
    CanonicalJointTopology {
        id: JointId::RightKneePitch,
        parent_link: "right_thigh_link",
        child_link: "right_shin_link",
        origin_xyz: [0.0, 0.0, -0.40],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 3.8,
        child_com_xyz: [0.0, 0.0, -0.19],
        child_geometry: CollisionGeometry::Cylinder {
            radius_m: 0.058,
            length_m: 0.38,
        },
        damping_nms_rad: 2.5,
        friction_nm: 0.6,
    },
    CanonicalJointTopology {
        id: JointId::RightAnklePitch,
        parent_link: "right_shin_link",
        child_link: "right_ankle_pitch_link",
        origin_xyz: [0.0, 0.0, -0.38],
        axis: [0.0, 1.0, 0.0],
        child_mass_kg: 0.7,
        child_com_xyz: [0.0, 0.0, -0.02],
        child_geometry: CollisionGeometry::Sphere { radius_m: 0.045 },
        damping_nms_rad: 1.2,
        friction_nm: 0.3,
    },
    CanonicalJointTopology {
        id: JointId::RightAnkleRoll,
        parent_link: "right_ankle_pitch_link",
        child_link: "right_foot_link",
        origin_xyz: [0.0, 0.0, -0.04],
        axis: [1.0, 0.0, 0.0],
        child_mass_kg: 1.3,
        child_com_xyz: [0.04, 0.0, -0.02],
        child_geometry: CollisionGeometry::Box {
            size_xyz: [0.24, 0.11, 0.045],
        },
        damping_nms_rad: 1.2,
        friction_nm: 0.3,
    },
];

impl KinematicModel33Dof {
    /// Alias canônico explícito para [`Self::canonical`] utilizado por exportadores URDF/JSON.
    pub fn canonical_humanoid_33dof() -> Self {
        Self::canonical()
    }

    /// Constrói o modelo cinemático e dinâmico canônico 33-DOF derivando todos os
    /// nomes e limites físicos diretamente de [`ActuatorMap::humanoid_33dof()`].
    pub fn canonical() -> Self {
        let map = ActuatorMap::humanoid_33dof();
        let root_geometry = CollisionGeometry::Box {
            size_xyz: [0.22, 0.24, 0.12],
        };
        let root_mass_kg = 4.0;
        let mut links = Vec::with_capacity(CANONICAL_LINK_COUNT);
        links.push(LinkSpec {
            name: CANONICAL_ROOT_LINK.to_string(),
            inertial: InertialSpec {
                mass_kg: root_mass_kg,
                origin_xyz: [0.0, 0.0, 0.0],
                inertia: InertiaTensor::from_geometry(root_mass_kg, root_geometry),
            },
            collision: CollisionEnvelope {
                origin_xyz: [0.0, 0.0, 0.0],
                geometry: root_geometry,
            },
        });

        let mut joints = Vec::with_capacity(DOF_COUNT);
        for topo in &CANONICAL_TOPOLOGY {
            let spec = map.spec(topo.id);
            links.push(LinkSpec {
                name: topo.child_link.to_string(),
                inertial: InertialSpec {
                    mass_kg: topo.child_mass_kg,
                    origin_xyz: topo.child_com_xyz,
                    inertia: InertiaTensor::from_geometry(topo.child_mass_kg, topo.child_geometry),
                },
                collision: CollisionEnvelope {
                    origin_xyz: topo.child_com_xyz,
                    geometry: topo.child_geometry,
                },
            });
            joints.push(JointKinematicSpec {
                id: topo.id,
                name: topo.id.name().to_string(),
                group: spec.group,
                joint_type: KinematicJointType::Revolute,
                parent_link: topo.parent_link.to_string(),
                child_link: topo.child_link.to_string(),
                origin_xyz: topo.origin_xyz,
                axis: topo.axis,
                limits: spec.limits,
                damping_nms_rad: topo.damping_nms_rad,
                friction_nm: topo.friction_nm,
            });
        }

        Self {
            name: CANONICAL_MODEL_NAME.to_string(),
            root_link: CANONICAL_ROOT_LINK.to_string(),
            links,
            joints,
        }
    }

    /// Deriva o vetor de 33 [`SafetyLimits`] imutáveis para o firmware `arkhe-safety-mcu`.
    pub fn to_safety_limits(&self) -> Result<[SafetyLimits; DOF_COUNT], ModelValidationError> {
        if self.joints.len() != DOF_COUNT {
            return Err(ModelValidationError::DofCountMismatch {
                expected: DOF_COUNT,
                actual: self.joints.len(),
            });
        }
        let mut out = [SafetyLimits::default(); DOF_COUNT];
        for (idx, joint) in self.joints.iter().enumerate() {
            out[idx] = SafetyLimits::new(
                f64::from(joint.limits.max_torque_nm),
                f64::from(joint.limits.max_velocity_rad_s),
                f64::from(joint.limits.min_position_rad),
                f64::from(joint.limits.max_position_rad),
            );
        }
        Ok(out)
    }

    /// Deriva os limites imutáveis [`SafetyLimits`] diretamente de [`ActuatorMap`].
    pub fn safety_limits_from_actuator_map(map: &ActuatorMap) -> [SafetyLimits; DOF_COUNT] {
        let mut out = [SafetyLimits::default(); DOF_COUNT];
        for (idx, spec) in map.specs().iter().enumerate() {
            out[idx] = SafetyLimits::new(
                f64::from(spec.limits.max_torque_nm),
                f64::from(spec.limits.max_velocity_rad_s),
                f64::from(spec.limits.min_position_rad),
                f64::from(spec.limits.max_position_rad),
            );
        }
        out
    }

    /// Serializa o modelo 33-DOF em URDF XML determinístico e canônico.
    pub fn to_urdf_xml(&self) -> String {
        let mut out = String::with_capacity(24 * 1024);
        out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        let _ = writeln!(
            out,
            "<robot name=\"{}\" arkhe_dof_count=\"{}\" arkhe_upper_dof=\"{}\" arkhe_lower_dof=\"{}\">",
            self.name, DOF_COUNT, UPPER_DOF_COUNT, LOWER_DOF_COUNT
        );
        for link in &self.links {
            let _ = writeln!(out, "  <link name=\"{}\">", link.name);
            out.push_str("    <inertial>\n");
            let _ = writeln!(
                out,
                "      <origin xyz=\"{:.6} {:.6} {:.6}\" rpy=\"0 0 0\"/>",
                link.inertial.origin_xyz[0],
                link.inertial.origin_xyz[1],
                link.inertial.origin_xyz[2]
            );
            let _ = writeln!(out, "      <mass value=\"{:.6}\"/>", link.inertial.mass_kg);
            let _ = writeln!(
                out,
                "      <inertia ixx=\"{:.8}\" ixy=\"{:.8}\" ixz=\"{:.8}\" iyy=\"{:.8}\" iyz=\"{:.8}\" izz=\"{:.8}\"/>",
                link.inertial.inertia.ixx,
                link.inertial.inertia.ixy,
                link.inertial.inertia.ixz,
                link.inertial.inertia.iyy,
                link.inertial.inertia.iyz,
                link.inertial.inertia.izz
            );
            out.push_str("    </inertial>\n");
            out.push_str("    <collision>\n");
            let _ = writeln!(
                out,
                "      <origin xyz=\"{:.6} {:.6} {:.6}\" rpy=\"0 0 0\"/>",
                link.collision.origin_xyz[0],
                link.collision.origin_xyz[1],
                link.collision.origin_xyz[2]
            );
            out.push_str("      <geometry>\n");
            match link.collision.geometry {
                CollisionGeometry::Box { size_xyz } => {
                    let _ = writeln!(
                        out,
                        "        <box size=\"{:.6} {:.6} {:.6}\"/>",
                        size_xyz[0], size_xyz[1], size_xyz[2]
                    );
                }
                CollisionGeometry::Cylinder { radius_m, length_m } => {
                    let _ = writeln!(
                        out,
                        "        <cylinder radius=\"{:.6}\" length=\"{:.6}\"/>",
                        radius_m, length_m
                    );
                }
                CollisionGeometry::Sphere { radius_m } => {
                    let _ = writeln!(out, "        <sphere radius=\"{:.6}\"/>", radius_m);
                }
            }
            out.push_str("      </geometry>\n");
            out.push_str("    </collision>\n");
            out.push_str("  </link>\n");
        }

        for joint in &self.joints {
            let group_label = match joint.group {
                ActuatorGroup::UpperBody => "upper_body",
                ActuatorGroup::LowerBody => "lower_body",
            };
            let _ = writeln!(
                out,
                "  <joint name=\"{}\" type=\"revolute\" arkhe_index=\"{}\" arkhe_group=\"{}\">",
                joint.name,
                joint.id.index(),
                group_label
            );
            let _ = writeln!(out, "    <parent link=\"{}\"/>", joint.parent_link);
            let _ = writeln!(out, "    <child link=\"{}\"/>", joint.child_link);
            let _ = writeln!(
                out,
                "    <origin xyz=\"{:.6} {:.6} {:.6}\" rpy=\"0 0 0\"/>",
                joint.origin_xyz[0], joint.origin_xyz[1], joint.origin_xyz[2]
            );
            let _ = writeln!(
                out,
                "    <axis xyz=\"{:.6} {:.6} {:.6}\"/>",
                joint.axis[0], joint.axis[1], joint.axis[2]
            );
            let _ = writeln!(
                out,
                "    <limit lower=\"{:.6}\" upper=\"{:.6}\" effort=\"{:.6}\" velocity=\"{:.6}\"/>",
                joint.limits.min_position_rad,
                joint.limits.max_position_rad,
                joint.limits.max_torque_nm,
                joint.limits.max_velocity_rad_s
            );
            let _ = writeln!(
                out,
                "    <dynamics damping=\"{:.6}\" friction=\"{:.6}\"/>",
                joint.damping_nms_rad, joint.friction_nm
            );
            out.push_str("  </joint>\n");
        }

        out.push_str("</robot>\n");
        out
    }

    /// Deriva o modelo MJCF XML determinístico a partir da árvore cinemática 33-DOF.
    pub fn to_mjcf_xml(&self) -> String {
        let link_map: HashMap<&str, &LinkSpec> = self
            .links
            .iter()
            .map(|link| (link.name.as_str(), link))
            .collect();
        let mut children_by_parent: HashMap<&str, Vec<&JointKinematicSpec>> = HashMap::new();
        for joint in &self.joints {
            children_by_parent
                .entry(joint.parent_link.as_str())
                .or_default()
                .push(joint);
        }

        let mut out = String::with_capacity(24 * 1024);
        out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        let _ = writeln!(out, "<mujoco model=\"{}\">", self.name);
        out.push_str(
            "  <compiler angle=\"radian\" coordinate=\"local\" inertiafromgeom=\"false\"/>\n",
        );
        out.push_str("  <option timestep=\"0.001\" gravity=\"0 0 -9.81\" integrator=\"RK4\"/>\n");
        out.push_str("  <size nuser_actuator=\"1\"/>\n");
        out.push_str("  <worldbody>\n");
        out.push_str(
            "    <geom name=\"floor\" type=\"plane\" pos=\"0 0 0\" size=\"20 20 0.1\" friction=\"0.8 0.005 0.0001\"/>\n",
        );
        if let Some(root_link) = link_map.get(self.root_link.as_str()) {
            write_mjcf_body(&mut out, root_link, None, &link_map, &children_by_parent, 2);
        }
        out.push_str("  </worldbody>\n");
        out.push_str("  <actuator>\n");
        for joint in &self.joints {
            let max_torque = f64::from(joint.limits.max_torque_nm);
            let _ = writeln!(
                out,
                "    <motor name=\"{}\" joint=\"{}\" ctrllimited=\"true\" ctrlrange=\"{:.6} {:.6}\" forcelimited=\"true\" forcerange=\"{:.6} {:.6}\" user=\"{:.6}\"/>",
                joint.name,
                joint.name,
                -max_torque,
                max_torque,
                -max_torque,
                max_torque,
                joint.limits.max_velocity_rad_s
            );
        }
        out.push_str("  </actuator>\n");
        out.push_str("</mujoco>\n");
        out
    }

    /// Faz parsing estrito de URDF XML e valida paridade fail-closed contra
    /// [`ActuatorMap`] e os limites do firmware `arkhe-safety-mcu`.
    pub fn parse_and_validate_urdf(
        urdf_xml: &str,
        map: &ActuatorMap,
        mcu_limits: &[SafetyLimits; DOF_COUNT],
    ) -> Result<Self, ModelValidationError> {
        let model = parse_urdf_xml(urdf_xml)?;
        model.validate_parity(map, mcu_limits)?;
        Ok(model)
    }

    /// Faz parsing estrito de MJCF XML derivado e valida paridade fail-closed contra
    /// [`ActuatorMap`] e os limites do firmware `arkhe-safety-mcu`.
    pub fn parse_and_validate_mjcf(
        mjcf_xml: &str,
        map: &ActuatorMap,
        mcu_limits: &[SafetyLimits; DOF_COUNT],
    ) -> Result<Self, ModelValidationError> {
        let model = parse_mjcf_xml(mjcf_xml)?;
        model.validate_parity(map, mcu_limits)?;
        Ok(model)
    }
}

fn write_mjcf_body(
    out: &mut String,
    link: &LinkSpec,
    incoming_joint: Option<&JointKinematicSpec>,
    link_map: &HashMap<&str, &LinkSpec>,
    children_by_parent: &HashMap<&str, Vec<&JointKinematicSpec>>,
    indent_level: usize,
) {
    let indent = "  ".repeat(indent_level);
    let inner = "  ".repeat(indent_level + 1);
    let pos = incoming_joint.map_or([0.0, 0.0, 0.0], |j| j.origin_xyz);
    let _ = writeln!(
        out,
        "{indent}<body name=\"{}\" pos=\"{:.6} {:.6} {:.6}\">",
        link.name, pos[0], pos[1], pos[2]
    );
    let _ = writeln!(
        out,
        "{inner}<inertial pos=\"{:.6} {:.6} {:.6}\" mass=\"{:.6}\" fullinertia=\"{:.8} {:.8} {:.8} {:.8} {:.8} {:.8}\"/>",
        link.inertial.origin_xyz[0],
        link.inertial.origin_xyz[1],
        link.inertial.origin_xyz[2],
        link.inertial.mass_kg,
        link.inertial.inertia.ixx,
        link.inertial.inertia.iyy,
        link.inertial.inertia.izz,
        link.inertial.inertia.ixy,
        link.inertial.inertia.ixz,
        link.inertial.inertia.iyz
    );
    match link.collision.geometry {
        CollisionGeometry::Box { size_xyz } => {
            let _ = writeln!(
                out,
                "{inner}<geom name=\"{}_col\" type=\"box\" pos=\"{:.6} {:.6} {:.6}\" size=\"{:.6} {:.6} {:.6}\"/>",
                link.name,
                link.collision.origin_xyz[0],
                link.collision.origin_xyz[1],
                link.collision.origin_xyz[2],
                size_xyz[0] * 0.5,
                size_xyz[1] * 0.5,
                size_xyz[2] * 0.5
            );
        }
        CollisionGeometry::Cylinder { radius_m, length_m } => {
            let _ = writeln!(
                out,
                "{inner}<geom name=\"{}_col\" type=\"cylinder\" pos=\"{:.6} {:.6} {:.6}\" size=\"{:.6} {:.6}\"/>",
                link.name,
                link.collision.origin_xyz[0],
                link.collision.origin_xyz[1],
                link.collision.origin_xyz[2],
                radius_m,
                length_m * 0.5
            );
        }
        CollisionGeometry::Sphere { radius_m } => {
            let _ = writeln!(
                out,
                "{inner}<geom name=\"{}_col\" type=\"sphere\" pos=\"{:.6} {:.6} {:.6}\" size=\"{:.6}\"/>",
                link.name,
                link.collision.origin_xyz[0],
                link.collision.origin_xyz[1],
                link.collision.origin_xyz[2],
                radius_m
            );
        }
    }
    if let Some(joint) = incoming_joint {
        let _ = writeln!(
            out,
            "{inner}<joint name=\"{}\" type=\"hinge\" axis=\"{:.6} {:.6} {:.6}\" limited=\"true\" range=\"{:.6} {:.6}\" damping=\"{:.6}\" frictionloss=\"{:.6}\"/>",
            joint.name,
            joint.axis[0],
            joint.axis[1],
            joint.axis[2],
            joint.limits.min_position_rad,
            joint.limits.max_position_rad,
            joint.damping_nms_rad,
            joint.friction_nm
        );
    }
    if let Some(children) = children_by_parent.get(link.name.as_str()) {
        for child_joint in children {
            if let Some(child_link) = link_map.get(child_joint.child_link.as_str()) {
                write_mjcf_body(
                    out,
                    child_link,
                    Some(child_joint),
                    link_map,
                    children_by_parent,
                    indent_level + 1,
                );
            }
        }
    }
    let _ = writeln!(out, "{indent}</body>");
}

impl HumanoidModelValidator for KinematicModel33Dof {
    fn validate_parity(
        &self,
        map: &ActuatorMap,
        mcu_limits: &[SafetyLimits; DOF_COUNT],
    ) -> Result<(), ModelValidationError> {
        if self.root_link != CANONICAL_ROOT_LINK {
            return Err(ModelValidationError::MissingRootLink {
                expected: CANONICAL_ROOT_LINK.to_string(),
                actual: self.root_link.clone(),
            });
        }

        // 1. Validar todos os elos (massa > 0, inércia positiva definida, colisão válida).
        let mut link_names = HashSet::with_capacity(self.links.len());
        for link in &self.links {
            if link.name.trim().is_empty() || !link_names.insert(link.name.as_str()) {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!("nome de elo vazio ou duplicado: {:?}", link.name),
                });
            }
            validate_vec3(
                link.inertial.origin_xyz,
                &format!("elo {}", link.name),
                "inertial.origin_xyz",
            )?;
            if !link.inertial.mass_kg.is_finite() {
                return Err(ModelValidationError::NonFiniteParameter {
                    context: format!("elo {}", link.name),
                    field: "mass_kg".to_string(),
                });
            }
            if link.inertial.mass_kg <= 0.0 {
                return Err(ModelValidationError::InvalidMass {
                    link: link.name.clone(),
                    mass_kg: link.inertial.mass_kg,
                });
            }
            link.inertial.inertia.validate(&link.name)?;
            validate_vec3(
                link.collision.origin_xyz,
                &format!("elo {}", link.name),
                "collision.origin_xyz",
            )?;
            link.collision.geometry.validate(&link.name)?;
        }

        if !link_names.contains(self.root_link.as_str()) {
            return Err(ModelValidationError::MissingRootLink {
                expected: CANONICAL_ROOT_LINK.to_string(),
                actual: "<ausente na lista de elos>".to_string(),
            });
        }

        // 2. Validar contagem total de DOF e partição 18 upper / 15 lower.
        if self.joints.len() != DOF_COUNT {
            return Err(ModelValidationError::DofCountMismatch {
                expected: DOF_COUNT,
                actual: self.joints.len(),
            });
        }

        let upper_count = self
            .joints
            .iter()
            .filter(|j| j.group == ActuatorGroup::UpperBody)
            .count();
        let lower_count = self
            .joints
            .iter()
            .filter(|j| j.group == ActuatorGroup::LowerBody)
            .count();
        if upper_count != UPPER_DOF_COUNT || lower_count != LOWER_DOF_COUNT {
            return Err(ModelValidationError::UpperLowerSplitMismatch {
                expected_upper: UPPER_DOF_COUNT,
                expected_lower: LOWER_DOF_COUNT,
                actual_upper: upper_count,
                actual_lower: lower_count,
            });
        }

        // 3. Validar cada junta (ordem, nome, elos, eixo, limites físicos e paridade MCU/EtherCAT).
        let mut seen_joints = HashSet::with_capacity(DOF_COUNT);
        for (idx, joint) in self.joints.iter().enumerate() {
            if !seen_joints.insert(joint.name.as_str()) {
                return Err(ModelValidationError::DuplicateJoint {
                    name: joint.name.clone(),
                });
            }
            let expected_id = JointId::ALL[idx];
            if joint.id != expected_id || joint.id.index() != idx {
                return Err(ModelValidationError::JointIndexMismatch {
                    joint: joint.id,
                    expected: idx,
                    actual: joint.id.index(),
                });
            }
            let expected_name = CANONICAL_JOINT_ACTUATOR_IDS[idx];
            if joint.name != expected_name {
                return Err(ModelValidationError::JointNameMismatch {
                    index: idx,
                    expected: expected_name.to_string(),
                    actual: joint.name.clone(),
                });
            }
            if !link_names.contains(joint.parent_link.as_str()) {
                return Err(ModelValidationError::UnknownLinkReference {
                    joint: joint.name.clone(),
                    link: joint.parent_link.clone(),
                });
            }
            if !link_names.contains(joint.child_link.as_str()) {
                return Err(ModelValidationError::UnknownLinkReference {
                    joint: joint.name.clone(),
                    link: joint.child_link.clone(),
                });
            }
            if joint.parent_link == joint.child_link {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!(
                        "junta {:?} possui parent_link igual a child_link ({:?})",
                        joint.name, joint.parent_link
                    ),
                });
            }

            validate_vec3(
                joint.origin_xyz,
                &format!("junta {}", joint.name),
                "origin_xyz",
            )?;
            validate_vec3(joint.axis, &format!("junta {}", joint.name), "axis")?;
            let axis_norm = (joint.axis[0] * joint.axis[0]
                + joint.axis[1] * joint.axis[1]
                + joint.axis[2] * joint.axis[2])
                .sqrt();
            if (axis_norm - 1.0).abs() > AXIS_UNIT_EPSILON {
                return Err(ModelValidationError::InvalidAxis {
                    joint: joint.name.clone(),
                    axis: joint.axis,
                });
            }
            if !joint.damping_nms_rad.is_finite() || joint.damping_nms_rad < 0.0 {
                return Err(ModelValidationError::NonFiniteParameter {
                    context: format!("junta {}", joint.name),
                    field: "damping_nms_rad".to_string(),
                });
            }
            if !joint.friction_nm.is_finite() || joint.friction_nm < 0.0 {
                return Err(ModelValidationError::NonFiniteParameter {
                    context: format!("junta {}", joint.name),
                    field: "friction_nm".to_string(),
                });
            }

            let min_pos = f64::from(joint.limits.min_position_rad);
            let max_pos = f64::from(joint.limits.max_position_rad);
            let max_vel = f64::from(joint.limits.max_velocity_rad_s);
            let max_trq = f64::from(joint.limits.max_torque_nm);
            if !min_pos.is_finite() || !max_pos.is_finite() {
                return Err(ModelValidationError::NonFiniteParameter {
                    context: format!("junta {}", joint.name),
                    field: "position_limits".to_string(),
                });
            }
            if min_pos >= max_pos {
                return Err(ModelValidationError::InvalidPositionRange {
                    joint: joint.name.clone(),
                    min: min_pos,
                    max: max_pos,
                });
            }
            if !max_vel.is_finite() || max_vel <= 0.0 {
                return Err(ModelValidationError::InvalidVelocityLimit {
                    joint: joint.name.clone(),
                    value: max_vel,
                });
            }
            if !max_trq.is_finite() || max_trq <= 0.0 {
                return Err(ModelValidationError::InvalidTorqueLimit {
                    joint: joint.name.clone(),
                    value: max_trq,
                });
            }

            // Paridade estrita contra ActuatorMap (arkhe-ethercat-types).
            let expected_ecat = map.spec(expected_id).limits;
            check_limit_parity(
                &joint.name,
                "ethercat.min_position_rad",
                f64::from(expected_ecat.min_position_rad),
                min_pos,
            )?;
            check_limit_parity(
                &joint.name,
                "ethercat.max_position_rad",
                f64::from(expected_ecat.max_position_rad),
                max_pos,
            )?;
            check_limit_parity(
                &joint.name,
                "ethercat.max_velocity_rad_s",
                f64::from(expected_ecat.max_velocity_rad_s),
                max_vel,
            )?;
            check_limit_parity(
                &joint.name,
                "ethercat.max_torque_nm",
                f64::from(expected_ecat.max_torque_nm),
                max_trq,
            )?;

            // Paridade estrita contra SafetyLimits (arkhe-safety-mcu).
            let expected_mcu = mcu_limits[idx];
            check_limit_parity(
                &joint.name,
                "mcu.min_position_rad",
                expected_mcu.min_position_rad(),
                min_pos,
            )?;
            check_limit_parity(
                &joint.name,
                "mcu.max_position_rad",
                expected_mcu.max_position_rad(),
                max_pos,
            )?;
            check_limit_parity(
                &joint.name,
                "mcu.max_velocity_radps",
                expected_mcu.max_velocity_radps(),
                max_vel,
            )?;
            check_limit_parity(
                &joint.name,
                "mcu.max_torque_nm",
                expected_mcu.max_torque_nm(),
                max_trq,
            )?;
        }

        // 4. Validar aciclicidade, conectividade e raiz única em O(V + E) = O(34)
        //    via mapa de adjacência indexado (`HashMap<&str, usize>`) e array fixo `[u8; 34]`.
        let node_count = self.links.len();
        let mut link_index: HashMap<&str, usize> = HashMap::with_capacity(node_count);
        for (idx, link) in self.links.iter().enumerate() {
            link_index.insert(link.name.as_str(), idx);
        }
        let Some(&root_idx) = link_index.get(self.root_link.as_str()) else {
            return Err(ModelValidationError::MissingRootLink {
                expected: CANONICAL_ROOT_LINK.to_string(),
                actual: self.root_link.clone(),
            });
        };

        let mut adjacency: Vec<Vec<usize>> = vec![Vec::new(); node_count];
        let mut in_degree_fixed = [0u8; CANONICAL_LINK_COUNT];
        let mut in_degree_extra: Vec<u8> = if node_count > CANONICAL_LINK_COUNT {
            vec![0u8; node_count]
        } else {
            Vec::new()
        };
        for joint in &self.joints {
            let p_idx = link_index[joint.parent_link.as_str()];
            let c_idx = link_index[joint.child_link.as_str()];
            adjacency[p_idx].push(c_idx);
            if node_count <= CANONICAL_LINK_COUNT {
                in_degree_fixed[c_idx] = in_degree_fixed[c_idx].saturating_add(1);
            } else {
                in_degree_extra[c_idx] = in_degree_extra[c_idx].saturating_add(1);
            }
        }

        let in_degree: &[u8] = if node_count <= CANONICAL_LINK_COUNT {
            &in_degree_fixed[..node_count]
        } else {
            &in_degree_extra[..node_count]
        };
        for (idx, &deg) in in_degree.iter().enumerate() {
            if idx == root_idx && deg != 0 {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!(
                        "elo raiz {:?} possui grau de entrada {deg} (esperado 0)",
                        self.links[idx].name
                    ),
                });
            }
            if idx != root_idx && deg != 1 {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!(
                        "elo {:?} possui grau de entrada {deg} (esperado 1)",
                        self.links[idx].name
                    ),
                });
            }
        }

        let mut color_fixed = [0u8; CANONICAL_LINK_COUNT];
        let mut color_extra: Vec<u8> = if node_count > CANONICAL_LINK_COUNT {
            vec![0u8; node_count]
        } else {
            Vec::new()
        };
        let color: &mut [u8] = if node_count <= CANONICAL_LINK_COUNT {
            &mut color_fixed[..node_count]
        } else {
            &mut color_extra[..node_count]
        };

        let mut dfs_stack: Vec<(usize, usize)> = Vec::with_capacity(node_count);
        color[root_idx] = 1;
        dfs_stack.push((root_idx, 0));
        let mut visited_count = 1usize;

        while let Some((node, edge_idx)) = dfs_stack.pop() {
            if edge_idx < adjacency[node].len() {
                let child = adjacency[node][edge_idx];
                dfs_stack.push((node, edge_idx + 1));
                if color[child] == 0 {
                    color[child] = 1;
                    visited_count += 1;
                    dfs_stack.push((child, 0));
                } else {
                    return Err(ModelValidationError::MalformedDocument {
                        reason: format!(
                            "ciclo detectado na árvore cinemática envolvendo o elo {:?}",
                            self.links[child].name
                        ),
                    });
                }
            } else {
                color[node] = 2;
            }
        }

        if visited_count != node_count {
            return Err(ModelValidationError::MalformedDocument {
                reason: format!(
                    "árvore cinemática desconexa: alcançados {visited_count} de {node_count} elos a partir de {:?}",
                    self.root_link
                ),
            });
        }

        Ok(())
    }
}

fn validate_vec3(v: [f64; 3], context: &str, field: &str) -> Result<(), ModelValidationError> {
    if v.iter().all(|c| c.is_finite()) {
        Ok(())
    } else {
        Err(ModelValidationError::NonFiniteParameter {
            context: context.to_string(),
            field: field.to_string(),
        })
    }
}

fn check_limit_parity(
    joint: &str,
    field: &'static str,
    expected: f64,
    actual: f64,
) -> Result<(), ModelValidationError> {
    if !expected.is_finite()
        || !actual.is_finite()
        || (expected - actual).abs() > LIMIT_PARITY_EPSILON
    {
        return Err(ModelValidationError::LimitParityMismatch {
            joint: joint.to_string(),
            field,
            expected,
            actual,
        });
    }
    Ok(())
}

// ============================================================================
// Parser XML determinístico minimalista (sem dependências externas) para URDF e MJCF
// ============================================================================

#[derive(Debug, Clone)]
struct XmlNode {
    tag: String,
    attrs: HashMap<String, String>,
    children: Vec<XmlNode>,
}

impl XmlNode {
    fn attr(&self, key: &str) -> Result<&str, ModelValidationError> {
        self.attrs.get(key).map(String::as_str).ok_or_else(|| {
            ModelValidationError::MalformedDocument {
                reason: format!("atributo obrigatório {key:?} ausente na tag <{}>", self.tag),
            }
        })
    }

    fn child(&self, tag: &str) -> Option<&XmlNode> {
        self.children.iter().find(|c| c.tag == tag)
    }
}

fn parse_xml_document(input: &str) -> Result<XmlNode, ModelValidationError> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root: Option<XmlNode> = None;

    while pos < bytes.len() {
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] != b'<' {
            // Texto entre tags (ignorado para URDF/MJCF baseados em atributos).
            while pos < bytes.len() && bytes[pos] != b'<' {
                pos += 1;
            }
            continue;
        }
        if input[pos..].starts_with("<!--") {
            let Some(end) = input[pos + 4..].find("-->") else {
                return Err(ModelValidationError::MalformedDocument {
                    reason: "comentário XML não fechado".to_string(),
                });
            };
            pos += 4 + end + 3;
            continue;
        }
        if input[pos..].starts_with("<?") {
            let Some(end) = input[pos + 2..].find("?>") else {
                return Err(ModelValidationError::MalformedDocument {
                    reason: "declaração XML não fechada".to_string(),
                });
            };
            pos += 2 + end + 2;
            continue;
        }
        if input[pos..].starts_with("</") {
            pos += 2;
            let tag = parse_ident(input, &mut pos)?;
            skip_ws(bytes, &mut pos);
            if pos >= bytes.len() || bytes[pos] != b'>' {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!("tag de fechamento </{tag}> malformada"),
                });
            }
            pos += 1;
            let Some(node) = stack.pop() else {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!("tag de fechamento </{tag}> inesperada"),
                });
            };
            if node.tag != tag {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!(
                        "tag de fechamento </{tag}> não corresponde a <{}>",
                        node.tag
                    ),
                });
            }
            if let Some(parent) = stack.last_mut() {
                parent.children.push(node);
            } else if root.is_none() {
                root = Some(node);
            } else {
                return Err(ModelValidationError::MalformedDocument {
                    reason: "múltiplos elementos raiz XML".to_string(),
                });
            }
            continue;
        }

        // Tag de abertura ou auto-fechada.
        pos += 1;
        let tag = parse_ident(input, &mut pos)?;
        let mut attrs = HashMap::new();
        let mut self_closing = false;

        loop {
            skip_ws(bytes, &mut pos);
            if pos >= bytes.len() {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!("fim inesperado dentro da tag <{tag}>"),
                });
            }
            if input[pos..].starts_with("/>") {
                pos += 2;
                self_closing = true;
                break;
            }
            if bytes[pos] == b'>' {
                pos += 1;
                break;
            }
            let key = parse_ident(input, &mut pos)?;
            skip_ws(bytes, &mut pos);
            if pos >= bytes.len() || bytes[pos] != b'=' {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!("esperado '=' após atributo {key:?} em <{tag}>"),
                });
            }
            pos += 1;
            skip_ws(bytes, &mut pos);
            if pos >= bytes.len() || (bytes[pos] != b'"' && bytes[pos] != b'\'') {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!("valor de atributo {key:?} sem aspas em <{tag}>"),
                });
            }
            let quote = bytes[pos];
            pos += 1;
            let start = pos;
            while pos < bytes.len() && bytes[pos] != quote {
                pos += 1;
            }
            if pos >= bytes.len() {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!("valor de atributo {key:?} não fechado em <{tag}>"),
                });
            }
            let val = input[start..pos].to_string();
            pos += 1;
            if attrs.insert(key.clone(), val).is_some() {
                return Err(ModelValidationError::MalformedDocument {
                    reason: format!("atributo duplicado {key:?} na tag <{tag}>"),
                });
            }
        }

        let node = XmlNode {
            tag,
            attrs,
            children: Vec::new(),
        };
        if self_closing {
            if let Some(parent) = stack.last_mut() {
                parent.children.push(node);
            } else if root.is_none() {
                root = Some(node);
            } else {
                return Err(ModelValidationError::MalformedDocument {
                    reason: "múltiplos elementos raiz XML".to_string(),
                });
            }
        } else {
            stack.push(node);
        }
    }

    if !stack.is_empty() {
        return Err(ModelValidationError::MalformedDocument {
            reason: format!("tag <{}> não fechada", stack[0].tag),
        });
    }

    root.ok_or_else(|| ModelValidationError::MalformedDocument {
        reason: "documento XML vazio".to_string(),
    })
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn parse_ident(input: &str, pos: &mut usize) -> Result<String, ModelValidationError> {
    let bytes = input.as_bytes();
    let start = *pos;
    while *pos < bytes.len()
        && (bytes[*pos].is_ascii_alphanumeric()
            || bytes[*pos] == b'_'
            || bytes[*pos] == b'-'
            || bytes[*pos] == b':')
    {
        *pos += 1;
    }
    if *pos == start {
        return Err(ModelValidationError::MalformedDocument {
            reason: format!("identificador XML esperado na posição {start}"),
        });
    }
    Ok(input[start..*pos].to_string())
}

fn parse_f64(raw: &str, context: &str, field: &str) -> Result<f64, ModelValidationError> {
    let parsed =
        raw.trim()
            .parse::<f64>()
            .map_err(|_| ModelValidationError::MalformedDocument {
                reason: format!("valor numérico inválido em {context}.{field}: {raw:?}"),
            })?;
    if !parsed.is_finite() {
        return Err(ModelValidationError::NonFiniteParameter {
            context: context.to_string(),
            field: field.to_string(),
        });
    }
    Ok(parsed)
}

fn parse_vec_n<const N: usize>(
    raw: &str,
    context: &str,
    field: &str,
) -> Result<[f64; N], ModelValidationError> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() != N {
        return Err(ModelValidationError::MalformedDocument {
            reason: format!(
                "esperados {N} valores em {context}.{field}, encontrados {}",
                parts.len()
            ),
        });
    }
    let mut out = [0.0; N];
    for (idx, part) in parts.into_iter().enumerate() {
        out[idx] = parse_f64(part, context, field)?;
    }
    Ok(out)
}

impl ParsedKinematicModel33Dof {
    /// Analisa um documento URDF XML usando o parser único canônico.
    pub fn parse_urdf(urdf_xml: &str) -> Result<Self, ModelValidationError> {
        let root = parse_xml_document(urdf_xml)?;
        if root.tag != "robot" {
            return Err(ModelValidationError::MalformedDocument {
                reason: format!(
                    "elemento raiz URDF esperado <robot>, encontrado <{}>",
                    root.tag
                ),
            });
        }
        let model_name = root.attr("name")?.to_string();
        if model_name.is_empty() {
            return Err(ModelValidationError::MalformedDocument {
                reason: "elemento raiz <robot name=\"...\"> ausente ou vazio".to_string(),
            });
        }

        let mut links = Vec::new();
        let mut joints = Vec::new();
        let mut link_indices = BTreeMap::new();
        let mut joint_indices = BTreeMap::new();
        let mut child_links = HashSet::new();

        for node in &root.children {
            match node.tag.as_str() {
                "link" => {
                    let name = node.attr("name")?.to_string();
                    let inertial_node = node.child("inertial").ok_or_else(|| {
                        ModelValidationError::InvalidInertia {
                            link: name.clone(),
                            reason: "bloco <inertial> ausente no elo".to_string(),
                        }
                    })?;
                    let inertial_origin_xyz = if let Some(orig) = inertial_node.child("origin") {
                        parse_vec_n::<3>(orig.attr("xyz")?, &name, "inertial.origin.xyz")?
                    } else {
                        [0.0, 0.0, 0.0]
                    };
                    let mass_node = inertial_node.child("mass").ok_or_else(|| {
                        ModelValidationError::InvalidMass {
                            link: name.clone(),
                            mass_kg: 0.0,
                        }
                    })?;
                    let mass_kg = parse_f64(mass_node.attr("value")?, &name, "inertial.mass")?;
                    let inertia_node = inertial_node.child("inertia").ok_or_else(|| {
                        ModelValidationError::InvalidInertia {
                            link: name.clone(),
                            reason: "bloco <inertia> ausente no elo".to_string(),
                        }
                    })?;
                    let inertia = InertiaTensor {
                        ixx: parse_f64(inertia_node.attr("ixx")?, &name, "inertia.ixx")?,
                        ixy: match inertia_node.attrs.get("ixy") {
                            Some(raw) => parse_f64(raw, &name, "inertia.ixy")?,
                            None => 0.0,
                        },
                        ixz: match inertia_node.attrs.get("ixz") {
                            Some(raw) => parse_f64(raw, &name, "inertia.ixz")?,
                            None => 0.0,
                        },
                        iyy: parse_f64(inertia_node.attr("iyy")?, &name, "inertia.iyy")?,
                        iyz: match inertia_node.attrs.get("iyz") {
                            Some(raw) => parse_f64(raw, &name, "inertia.iyz")?,
                            None => 0.0,
                        },
                        izz: parse_f64(inertia_node.attr("izz")?, &name, "inertia.izz")?,
                    };

                    let collision = if let Some(collision_node) = node.child("collision") {
                        let col_origin = if let Some(orig) = collision_node.child("origin") {
                            parse_vec_n::<3>(orig.attr("xyz")?, &name, "collision.origin.xyz")?
                        } else {
                            [0.0, 0.0, 0.0]
                        };
                        let geom_node = collision_node.child("geometry").ok_or_else(|| {
                            ModelValidationError::InvalidCollisionEnvelope {
                                link: name.clone(),
                                reason: "bloco <geometry> ausente na colisão".to_string(),
                            }
                        })?;
                        let geometry = if let Some(b) = geom_node.child("box") {
                            CollisionGeometry::Box {
                                size_xyz: parse_vec_n::<3>(
                                    b.attr("size")?,
                                    &name,
                                    "collision.box.size",
                                )?,
                            }
                        } else if let Some(c) = geom_node.child("cylinder") {
                            CollisionGeometry::Cylinder {
                                radius_m: parse_f64(
                                    c.attr("radius")?,
                                    &name,
                                    "collision.cylinder.radius",
                                )?,
                                length_m: parse_f64(
                                    c.attr("length")?,
                                    &name,
                                    "collision.cylinder.length",
                                )?,
                            }
                        } else if let Some(s) = geom_node.child("sphere") {
                            CollisionGeometry::Sphere {
                                radius_m: parse_f64(
                                    s.attr("radius")?,
                                    &name,
                                    "collision.sphere.radius",
                                )?,
                            }
                        } else {
                            return Err(ModelValidationError::InvalidCollisionEnvelope {
                                link: name,
                                reason: "primitiva geométrica de colisão ausente ou não suportada"
                                    .to_string(),
                            });
                        };
                        Some(CollisionEnvelope {
                            origin_xyz: col_origin,
                            geometry,
                        })
                    } else {
                        None
                    };

                    let idx = links.len();
                    link_indices.entry(name.clone()).or_insert(idx);
                    links.push(ParsedLinkSpec {
                        name,
                        mass_kg,
                        inertial_origin_xyz,
                        inertia,
                        collision,
                    });
                }
                "joint" => {
                    let name = node.attr("name")?.to_string();
                    let jtype = node.attr("type")?;
                    if jtype != "revolute" {
                        return Err(ModelValidationError::MalformedDocument {
                            reason: format!(
                                "tipo de junta não suportado em {name:?}: esperado \"revolute\", encontrado {jtype:?}"
                            ),
                        });
                    }
                    let parent_link = node
                        .child("parent")
                        .ok_or_else(|| ModelValidationError::MalformedDocument {
                            reason: format!("junta {name:?} sem <parent>"),
                        })?
                        .attr("link")?
                        .to_string();
                    let child_link = node
                        .child("child")
                        .ok_or_else(|| ModelValidationError::MalformedDocument {
                            reason: format!("junta {name:?} sem <child>"),
                        })?
                        .attr("link")?
                        .to_string();
                    child_links.insert(child_link.clone());

                    let origin_xyz = if let Some(orig) = node.child("origin") {
                        parse_vec_n::<3>(orig.attr("xyz")?, &name, "joint.origin.xyz")?
                    } else {
                        [0.0, 0.0, 0.0]
                    };
                    let axis_node = node.child("axis").ok_or_else(|| {
                        ModelValidationError::MalformedDocument {
                            reason: format!("junta {name:?} sem <axis>"),
                        }
                    })?;
                    let axis = parse_vec_n::<3>(axis_node.attr("xyz")?, &name, "joint.axis.xyz")?;
                    let limit_node = node.child("limit").ok_or_else(|| {
                        ModelValidationError::MalformedDocument {
                            reason: format!("junta {name:?} sem <limit>"),
                        }
                    })?;
                    let min_position_rad =
                        parse_f64(limit_node.attr("lower")?, &name, "limit.lower")?;
                    let max_position_rad =
                        parse_f64(limit_node.attr("upper")?, &name, "limit.upper")?;
                    let max_torque_nm =
                        parse_f64(limit_node.attr("effort")?, &name, "limit.effort")?;
                    let max_velocity_rad_s =
                        parse_f64(limit_node.attr("velocity")?, &name, "limit.velocity")?;

                    let (damping_nms_rad, friction_nm) =
                        if let Some(dyn_node) = node.child("dynamics") {
                            (
                                parse_f64(dyn_node.attr("damping")?, &name, "dynamics.damping")?,
                                parse_f64(dyn_node.attr("friction")?, &name, "dynamics.friction")?,
                            )
                        } else {
                            (0.0, 0.0)
                        };

                    let idx = joints.len();
                    joint_indices.entry(name.clone()).or_insert(idx);
                    joints.push(ParsedJointSpec {
                        name,
                        parent_link,
                        child_link,
                        origin_xyz,
                        axis,
                        min_position_rad,
                        max_position_rad,
                        max_velocity_rad_s,
                        max_torque_nm,
                        damping_nms_rad,
                        friction_nm,
                    });
                }
                _ => {}
            }
        }

        let root_link = links
            .iter()
            .find(|link| !child_links.contains(&link.name))
            .map(|link| link.name.clone())
            .unwrap_or_default();

        Ok(Self {
            model_name,
            root_link,
            links,
            joints,
            link_indices,
            joint_indices,
        })
    }

    /// Analisa um documento MJCF (MuJoCo XML) usando o parser único canônico.
    pub fn parse_mjcf(mjcf_xml: &str) -> Result<Self, ModelValidationError> {
        let root = parse_xml_document(mjcf_xml)?;
        if root.tag != "mujoco" {
            return Err(ModelValidationError::MalformedDocument {
                reason: format!(
                    "elemento raiz MJCF esperado <mujoco>, encontrado <{}>",
                    root.tag
                ),
            });
        }
        let model_name = root.attr("model")?.to_string();
        if model_name.is_empty() {
            return Err(ModelValidationError::MalformedDocument {
                reason: "elemento raiz <mujoco model=\"...\"> ausente ou vazio".to_string(),
            });
        }

        let actuator_node =
            root.child("actuator")
                .ok_or_else(|| ModelValidationError::MalformedDocument {
                    reason: "bloco <actuator> ausente no MJCF".to_string(),
                })?;
        let mut motor_limits: BTreeMap<String, (f64, f64)> = BTreeMap::new();
        for motor in &actuator_node.children {
            if motor.tag != "motor" {
                continue;
            }
            let joint_name = motor.attr("joint")?.to_string();
            let ctrl_range = parse_vec_n::<2>(motor.attr("ctrlrange")?, &joint_name, "ctrlrange")?;
            let force_range =
                parse_vec_n::<2>(motor.attr("forcerange")?, &joint_name, "forcerange")?;
            if (ctrl_range[0] + ctrl_range[1]).abs() > 1e-9
                || (force_range[0] + force_range[1]).abs() > 1e-9
                || (ctrl_range[1] - force_range[1]).abs() > 1e-9
            {
                return Err(ModelValidationError::InvalidTorqueLimit {
                    joint: joint_name,
                    value: force_range[1],
                });
            }
            let raw_vel = motor
                .attr("user")
                .or_else(|_| motor.attr("arkhe_velocity_limit"))?;
            let vel = parse_f64(raw_vel, &joint_name, "user")?;
            if motor_limits
                .insert(joint_name.clone(), (force_range[1], vel))
                .is_some()
            {
                return Err(ModelValidationError::DuplicateJoint { name: joint_name });
            }
        }

        let worldbody =
            root.child("worldbody")
                .ok_or_else(|| ModelValidationError::MalformedDocument {
                    reason: "bloco <worldbody> ausente no MJCF".to_string(),
                })?;
        let root_body =
            worldbody
                .child("body")
                .ok_or_else(|| ModelValidationError::MissingRootLink {
                    expected: CANONICAL_ROOT_LINK.to_string(),
                    actual: "<worldbody sem body>".to_string(),
                })?;

        let mut links = Vec::new();
        let mut joints = Vec::new();
        let mut link_indices = BTreeMap::new();
        let mut joint_indices = BTreeMap::new();
        collect_parsed_mjcf_body(
            root_body,
            None,
            &motor_limits,
            &mut links,
            &mut joints,
            &mut link_indices,
            &mut joint_indices,
        )?;

        let root_link = links.first().map(|l| l.name.clone()).unwrap_or_default();

        Ok(Self {
            model_name,
            root_link,
            links,
            joints,
            link_indices,
            joint_indices,
        })
    }

    /// Converte o modelo parseado para [`KinematicModel33Dof`] estrito, exigindo
    /// envoltórios de colisão completos e identificadores canônicos via [`KinematicParityInvariants`].
    pub fn into_strict_model(
        self,
        invariants: &KinematicParityInvariants,
    ) -> Result<KinematicModel33Dof, ModelValidationError> {
        let mut links = Vec::with_capacity(self.links.len());
        for link in self.links {
            let collision =
                link.collision
                    .ok_or_else(|| ModelValidationError::InvalidCollisionEnvelope {
                        link: link.name.clone(),
                        reason: "bloco de colisão ausente no elo".to_string(),
                    })?;
            links.push(LinkSpec {
                name: link.name,
                inertial: InertialSpec {
                    mass_kg: link.mass_kg,
                    origin_xyz: link.inertial_origin_xyz,
                    inertia: link.inertia,
                },
                collision,
            });
        }

        let mut joints = Vec::with_capacity(self.joints.len());
        for (idx, joint) in self.joints.into_iter().enumerate() {
            let id = invariants.joint_id_by_name(&joint.name).ok_or_else(|| {
                ModelValidationError::JointNameMismatch {
                    index: idx,
                    expected: CANONICAL_JOINT_ACTUATOR_IDS
                        .get(idx)
                        .copied()
                        .unwrap_or("<fora_de_faixa>")
                        .to_string(),
                    actual: joint.name.clone(),
                }
            })?;
            let base_temp = invariants.specs()[id.index()].limits.max_temperature_c;
            joints.push(JointKinematicSpec {
                id,
                name: joint.name,
                group: id.group(),
                joint_type: KinematicJointType::Revolute,
                parent_link: joint.parent_link,
                child_link: joint.child_link,
                origin_xyz: joint.origin_xyz,
                axis: joint.axis,
                limits: JointLimits {
                    min_position_rad: joint.min_position_rad as f32,
                    max_position_rad: joint.max_position_rad as f32,
                    max_velocity_rad_s: joint.max_velocity_rad_s as f32,
                    max_torque_nm: joint.max_torque_nm as f32,
                    max_temperature_c: base_temp,
                },
                damping_nms_rad: joint.damping_nms_rad,
                friction_nm: joint.friction_nm,
            });
        }

        Ok(KinematicModel33Dof {
            name: self.model_name,
            root_link: self.root_link,
            links,
            joints,
        })
    }
}

fn collect_parsed_mjcf_body(
    body: &XmlNode,
    parent_link: Option<&str>,
    motor_limits: &BTreeMap<String, (f64, f64)>,
    links: &mut Vec<ParsedLinkSpec>,
    joints: &mut Vec<ParsedJointSpec>,
    link_indices: &mut BTreeMap<String, usize>,
    joint_indices: &mut BTreeMap<String, usize>,
) -> Result<(), ModelValidationError> {
    let name = body.attr("name")?.to_string();
    let body_pos = match body.attrs.get("pos") {
        Some(raw) => parse_vec_n::<3>(raw, &name, "body.pos")?,
        None => [0.0, 0.0, 0.0],
    };

    let inertial_node =
        body.child("inertial")
            .ok_or_else(|| ModelValidationError::InvalidInertia {
                link: name.clone(),
                reason: "bloco <inertial> ausente no corpo MJCF".to_string(),
            })?;
    let com_pos = match inertial_node.attrs.get("pos") {
        Some(raw) => parse_vec_n::<3>(raw, &name, "inertial.pos")?,
        None => [0.0, 0.0, 0.0],
    };
    let mass_kg = parse_f64(inertial_node.attr("mass")?, &name, "inertial.mass")?;
    let inertia = if let Some(raw_full) = inertial_node.attrs.get("fullinertia") {
        let full = parse_vec_n::<6>(raw_full, &name, "inertial.fullinertia")?;
        InertiaTensor {
            ixx: full[0],
            iyy: full[1],
            izz: full[2],
            ixy: full[3],
            ixz: full[4],
            iyz: full[5],
        }
    } else if let Some(raw_diag) = inertial_node.attrs.get("diaginertia") {
        let diag = parse_vec_n::<3>(raw_diag, &name, "inertial.diaginertia")?;
        InertiaTensor {
            ixx: diag[0],
            ixy: 0.0,
            ixz: 0.0,
            iyy: diag[1],
            iyz: 0.0,
            izz: diag[2],
        }
    } else {
        return Err(ModelValidationError::InvalidInertia {
            link: name,
            reason: "atributo obrigatório 'fullinertia' ou 'diaginertia' ausente em <inertial>"
                .to_string(),
        });
    };

    let collision = if let Some(geom_node) = body.child("geom") {
        let geom_pos = match geom_node.attrs.get("pos") {
            Some(raw) => parse_vec_n::<3>(raw, &name, "geom.pos")?,
            None => [0.0, 0.0, 0.0],
        };
        let geom_type = geom_node.attr("type")?;
        let geometry = match geom_type {
            "box" => {
                let half = parse_vec_n::<3>(geom_node.attr("size")?, &name, "geom.box.size")?;
                CollisionGeometry::Box {
                    size_xyz: [half[0] * 2.0, half[1] * 2.0, half[2] * 2.0],
                }
            }
            "cylinder" => {
                let sz = parse_vec_n::<2>(geom_node.attr("size")?, &name, "geom.cylinder.size")?;
                CollisionGeometry::Cylinder {
                    radius_m: sz[0],
                    length_m: sz[1] * 2.0,
                }
            }
            "sphere" => {
                let r = parse_f64(geom_node.attr("size")?, &name, "geom.sphere.size")?;
                CollisionGeometry::Sphere { radius_m: r }
            }
            other => {
                return Err(ModelValidationError::InvalidCollisionEnvelope {
                    link: name,
                    reason: format!("tipo geométrico MJCF não suportado: {other:?}"),
                });
            }
        };
        Some(CollisionEnvelope {
            origin_xyz: geom_pos,
            geometry,
        })
    } else {
        None
    };

    let link_idx = links.len();
    link_indices.entry(name.clone()).or_insert(link_idx);
    links.push(ParsedLinkSpec {
        name: name.clone(),
        mass_kg,
        inertial_origin_xyz: com_pos,
        inertia,
        collision,
    });

    if let Some(parent) = parent_link {
        let joint_node =
            body.child("joint")
                .ok_or_else(|| ModelValidationError::MalformedDocument {
                    reason: format!("corpo filho {name:?} sem <joint> no MJCF"),
                })?;
        let jname = joint_node.attr("name")?.to_string();
        let jtype = joint_node
            .attrs
            .get("type")
            .map(String::as_str)
            .unwrap_or("hinge");
        if jtype != "hinge" {
            return Err(ModelValidationError::MalformedDocument {
                reason: format!(
                    "tipo de junta MJCF não suportado em {jname:?}: esperado \"hinge\", encontrado {jtype:?}"
                ),
            });
        }
        let axis = parse_vec_n::<3>(joint_node.attr("axis")?, &jname, "joint.axis")?;
        let range = parse_vec_n::<2>(joint_node.attr("range")?, &jname, "joint.range")?;
        let damping_nms_rad = match joint_node.attrs.get("damping") {
            Some(raw) => parse_f64(raw, &jname, "joint.damping")?,
            None => 0.0,
        };
        let friction_nm = match joint_node.attrs.get("frictionloss") {
            Some(raw) => parse_f64(raw, &jname, "joint.frictionloss")?,
            None => 0.0,
        };
        let &(max_torque_nm, max_velocity_rad_s) =
            motor_limits
                .get(&jname)
                .ok_or_else(|| ModelValidationError::MalformedDocument {
                    reason: format!("atuador <motor> ausente para junta MJCF {jname:?}"),
                })?;

        let joint_idx = joints.len();
        joint_indices.entry(jname.clone()).or_insert(joint_idx);
        joints.push(ParsedJointSpec {
            name: jname,
            parent_link: parent.to_string(),
            child_link: name.clone(),
            origin_xyz: body_pos,
            axis,
            min_position_rad: range[0],
            max_position_rad: range[1],
            max_velocity_rad_s,
            max_torque_nm,
            damping_nms_rad,
            friction_nm,
        });
    }

    for child in &body.children {
        if child.tag == "body" {
            collect_parsed_mjcf_body(
                child,
                Some(&name),
                motor_limits,
                links,
                joints,
                link_indices,
                joint_indices,
            )?;
        }
    }
    Ok(())
}

fn joint_id_from_name(name: &str) -> Option<JointId> {
    CANONICAL_JOINT_ACTUATOR_IDS
        .iter()
        .position(|&candidate| candidate == name)
        .and_then(JointId::from_index)
}

fn parse_urdf_xml(urdf_xml: &str) -> Result<KinematicModel33Dof, ModelValidationError> {
    let root = parse_xml_document(urdf_xml)?;
    if root.tag != "robot" {
        return Err(ModelValidationError::MalformedDocument {
            reason: format!(
                "elemento raiz URDF esperado <robot>, encontrado <{}>",
                root.tag
            ),
        });
    }
    let model_name = root.attr("name")?.to_string();

    let mut links = Vec::new();
    let mut joints = Vec::new();
    let mut child_links = HashSet::new();

    for node in &root.children {
        match node.tag.as_str() {
            "link" => {
                let name = node.attr("name")?.to_string();
                let inertial_node =
                    node.child("inertial")
                        .ok_or_else(|| ModelValidationError::InvalidInertia {
                            link: name.clone(),
                            reason: "bloco <inertial> ausente no elo".to_string(),
                        })?;
                let origin_xyz = if let Some(orig) = inertial_node.child("origin") {
                    parse_vec_n::<3>(orig.attr("xyz")?, &name, "inertial.origin.xyz")?
                } else {
                    [0.0, 0.0, 0.0]
                };
                let mass_node = inertial_node.child("mass").ok_or_else(|| {
                    ModelValidationError::InvalidMass {
                        link: name.clone(),
                        mass_kg: 0.0,
                    }
                })?;
                let mass_kg = parse_f64(mass_node.attr("value")?, &name, "inertial.mass")?;
                let inertia_node = inertial_node.child("inertia").ok_or_else(|| {
                    ModelValidationError::InvalidInertia {
                        link: name.clone(),
                        reason: "bloco <inertia> ausente no elo".to_string(),
                    }
                })?;
                let inertia = InertiaTensor {
                    ixx: parse_f64(inertia_node.attr("ixx")?, &name, "inertia.ixx")?,
                    ixy: parse_f64(inertia_node.attr("ixy")?, &name, "inertia.ixy")?,
                    ixz: parse_f64(inertia_node.attr("ixz")?, &name, "inertia.ixz")?,
                    iyy: parse_f64(inertia_node.attr("iyy")?, &name, "inertia.iyy")?,
                    iyz: parse_f64(inertia_node.attr("iyz")?, &name, "inertia.iyz")?,
                    izz: parse_f64(inertia_node.attr("izz")?, &name, "inertia.izz")?,
                };

                let collision_node = node.child("collision").ok_or_else(|| {
                    ModelValidationError::InvalidCollisionEnvelope {
                        link: name.clone(),
                        reason: "bloco <collision> ausente no elo".to_string(),
                    }
                })?;
                let col_origin = if let Some(orig) = collision_node.child("origin") {
                    parse_vec_n::<3>(orig.attr("xyz")?, &name, "collision.origin.xyz")?
                } else {
                    [0.0, 0.0, 0.0]
                };
                let geom_node = collision_node.child("geometry").ok_or_else(|| {
                    ModelValidationError::InvalidCollisionEnvelope {
                        link: name.clone(),
                        reason: "bloco <geometry> ausente na colisão".to_string(),
                    }
                })?;
                let geometry = if let Some(b) = geom_node.child("box") {
                    CollisionGeometry::Box {
                        size_xyz: parse_vec_n::<3>(b.attr("size")?, &name, "collision.box.size")?,
                    }
                } else if let Some(c) = geom_node.child("cylinder") {
                    CollisionGeometry::Cylinder {
                        radius_m: parse_f64(c.attr("radius")?, &name, "collision.cylinder.radius")?,
                        length_m: parse_f64(c.attr("length")?, &name, "collision.cylinder.length")?,
                    }
                } else if let Some(s) = geom_node.child("sphere") {
                    CollisionGeometry::Sphere {
                        radius_m: parse_f64(s.attr("radius")?, &name, "collision.sphere.radius")?,
                    }
                } else {
                    return Err(ModelValidationError::InvalidCollisionEnvelope {
                        link: name,
                        reason: "primitiva geométrica de colisão ausente ou não suportada"
                            .to_string(),
                    });
                };

                links.push(LinkSpec {
                    name,
                    inertial: InertialSpec {
                        mass_kg,
                        origin_xyz,
                        inertia,
                    },
                    collision: CollisionEnvelope {
                        origin_xyz: col_origin,
                        geometry,
                    },
                });
            }
            "joint" => {
                let name = node.attr("name")?.to_string();
                let jtype = node.attr("type")?;
                if jtype != "revolute" {
                    return Err(ModelValidationError::MalformedDocument {
                        reason: format!(
                            "tipo de junta não suportado em {name:?}: esperado \"revolute\", encontrado {jtype:?}"
                        ),
                    });
                }
                let idx = joints.len();
                let id = joint_id_from_name(&name).ok_or_else(|| {
                    ModelValidationError::JointNameMismatch {
                        index: idx,
                        expected: CANONICAL_JOINT_ACTUATOR_IDS
                            .get(idx)
                            .copied()
                            .unwrap_or("<fora_de_faixa>")
                            .to_string(),
                        actual: name.clone(),
                    }
                })?;
                let parent_link = node
                    .child("parent")
                    .ok_or_else(|| ModelValidationError::MalformedDocument {
                        reason: format!("junta {name:?} sem <parent>"),
                    })?
                    .attr("link")?
                    .to_string();
                let child_link = node
                    .child("child")
                    .ok_or_else(|| ModelValidationError::MalformedDocument {
                        reason: format!("junta {name:?} sem <child>"),
                    })?
                    .attr("link")?
                    .to_string();
                child_links.insert(child_link.clone());

                let origin_xyz = if let Some(orig) = node.child("origin") {
                    parse_vec_n::<3>(orig.attr("xyz")?, &name, "joint.origin.xyz")?
                } else {
                    [0.0, 0.0, 0.0]
                };
                let axis_node =
                    node.child("axis")
                        .ok_or_else(|| ModelValidationError::MalformedDocument {
                            reason: format!("junta {name:?} sem <axis>"),
                        })?;
                let axis = parse_vec_n::<3>(axis_node.attr("xyz")?, &name, "joint.axis.xyz")?;
                let limit_node =
                    node.child("limit")
                        .ok_or_else(|| ModelValidationError::MalformedDocument {
                            reason: format!("junta {name:?} sem <limit>"),
                        })?;
                let lower = parse_f64(limit_node.attr("lower")?, &name, "limit.lower")?;
                let upper = parse_f64(limit_node.attr("upper")?, &name, "limit.upper")?;
                let effort = parse_f64(limit_node.attr("effort")?, &name, "limit.effort")?;
                let velocity = parse_f64(limit_node.attr("velocity")?, &name, "limit.velocity")?;

                let (damping, friction) = if let Some(dyn_node) = node.child("dynamics") {
                    (
                        parse_f64(dyn_node.attr("damping")?, &name, "dynamics.damping")?,
                        parse_f64(dyn_node.attr("friction")?, &name, "dynamics.friction")?,
                    )
                } else {
                    (0.0, 0.0)
                };

                let base_temp = ActuatorMap::humanoid_33dof()
                    .spec(id)
                    .limits
                    .max_temperature_c;
                joints.push(JointKinematicSpec {
                    id,
                    name,
                    group: id.group(),
                    joint_type: KinematicJointType::Revolute,
                    parent_link,
                    child_link,
                    origin_xyz,
                    axis,
                    limits: JointLimits {
                        min_position_rad: lower as f32,
                        max_position_rad: upper as f32,
                        max_velocity_rad_s: velocity as f32,
                        max_torque_nm: effort as f32,
                        max_temperature_c: base_temp,
                    },
                    damping_nms_rad: damping,
                    friction_nm: friction,
                });
            }
            _ => {}
        }
    }

    let root_link = links
        .iter()
        .find(|link| !child_links.contains(&link.name))
        .map(|link| link.name.clone())
        .unwrap_or_default();

    Ok(KinematicModel33Dof {
        name: model_name,
        root_link,
        links,
        joints,
    })
}

fn parse_mjcf_xml(mjcf_xml: &str) -> Result<KinematicModel33Dof, ModelValidationError> {
    let root = parse_xml_document(mjcf_xml)?;
    if root.tag != "mujoco" {
        return Err(ModelValidationError::MalformedDocument {
            reason: format!(
                "elemento raiz MJCF esperado <mujoco>, encontrado <{}>",
                root.tag
            ),
        });
    }
    let model_name = root.attr("model")?.to_string();

    // Extrair limites de torque e velocidade dos atuadores MJCF.
    let actuator_node =
        root.child("actuator")
            .ok_or_else(|| ModelValidationError::MalformedDocument {
                reason: "bloco <actuator> ausente no MJCF".to_string(),
            })?;
    let mut motor_limits: HashMap<String, (f64, f64)> = HashMap::new();
    for motor in &actuator_node.children {
        if motor.tag != "motor" {
            continue;
        }
        let joint_name = motor.attr("joint")?.to_string();
        let ctrl_range = parse_vec_n::<2>(motor.attr("ctrlrange")?, &joint_name, "ctrlrange")?;
        let force_range = parse_vec_n::<2>(motor.attr("forcerange")?, &joint_name, "forcerange")?;
        if (ctrl_range[0] + ctrl_range[1]).abs() > LIMIT_PARITY_EPSILON
            || (force_range[0] + force_range[1]).abs() > LIMIT_PARITY_EPSILON
            || (ctrl_range[1] - force_range[1]).abs() > LIMIT_PARITY_EPSILON
        {
            return Err(ModelValidationError::InvalidTorqueLimit {
                joint: joint_name,
                value: force_range[1],
            });
        }
        let raw_vel = motor
            .attr("user")
            .or_else(|_| motor.attr("arkhe_velocity_limit"))?;
        let vel = parse_f64(raw_vel, &joint_name, "user")?;
        if motor_limits
            .insert(joint_name.clone(), (force_range[1], vel))
            .is_some()
        {
            return Err(ModelValidationError::DuplicateJoint { name: joint_name });
        }
    }

    let worldbody =
        root.child("worldbody")
            .ok_or_else(|| ModelValidationError::MalformedDocument {
                reason: "bloco <worldbody> ausente no MJCF".to_string(),
            })?;
    let root_body =
        worldbody
            .child("body")
            .ok_or_else(|| ModelValidationError::MissingRootLink {
                expected: CANONICAL_ROOT_LINK.to_string(),
                actual: "<worldbody sem body>".to_string(),
            })?;

    let mut links = Vec::new();
    let mut joints = Vec::new();
    collect_mjcf_body(root_body, None, &motor_limits, &mut links, &mut joints)?;

    let root_link = links.first().map(|l| l.name.clone()).unwrap_or_default();

    Ok(KinematicModel33Dof {
        name: model_name,
        root_link,
        links,
        joints,
    })
}

fn collect_mjcf_body(
    body: &XmlNode,
    parent_link: Option<&str>,
    motor_limits: &HashMap<String, (f64, f64)>,
    links: &mut Vec<LinkSpec>,
    joints: &mut Vec<JointKinematicSpec>,
) -> Result<(), ModelValidationError> {
    let name = body.attr("name")?.to_string();
    let body_pos = parse_vec_n::<3>(body.attr("pos")?, &name, "body.pos")?;

    let inertial_node =
        body.child("inertial")
            .ok_or_else(|| ModelValidationError::InvalidInertia {
                link: name.clone(),
                reason: "bloco <inertial> ausente no corpo MJCF".to_string(),
            })?;
    let com_pos = parse_vec_n::<3>(inertial_node.attr("pos")?, &name, "inertial.pos")?;
    let mass_kg = parse_f64(inertial_node.attr("mass")?, &name, "inertial.mass")?;
    let fullinertia = parse_vec_n::<6>(
        inertial_node.attr("fullinertia")?,
        &name,
        "inertial.fullinertia",
    )?;
    let inertia = InertiaTensor {
        ixx: fullinertia[0],
        iyy: fullinertia[1],
        izz: fullinertia[2],
        ixy: fullinertia[3],
        ixz: fullinertia[4],
        iyz: fullinertia[5],
    };

    let geom_node =
        body.child("geom")
            .ok_or_else(|| ModelValidationError::InvalidCollisionEnvelope {
                link: name.clone(),
                reason: "bloco <geom> de colisão ausente no corpo MJCF".to_string(),
            })?;
    let geom_pos = parse_vec_n::<3>(geom_node.attr("pos")?, &name, "geom.pos")?;
    let geom_type = geom_node.attr("type")?;
    let geometry = match geom_type {
        "box" => {
            let half = parse_vec_n::<3>(geom_node.attr("size")?, &name, "geom.box.size")?;
            CollisionGeometry::Box {
                size_xyz: [half[0] * 2.0, half[1] * 2.0, half[2] * 2.0],
            }
        }
        "cylinder" => {
            let sz = parse_vec_n::<2>(geom_node.attr("size")?, &name, "geom.cylinder.size")?;
            CollisionGeometry::Cylinder {
                radius_m: sz[0],
                length_m: sz[1] * 2.0,
            }
        }
        "sphere" => {
            let r = parse_f64(geom_node.attr("size")?, &name, "geom.sphere.size")?;
            CollisionGeometry::Sphere { radius_m: r }
        }
        other => {
            return Err(ModelValidationError::InvalidCollisionEnvelope {
                link: name,
                reason: format!("tipo geométrico MJCF não suportado: {other:?}"),
            });
        }
    };

    links.push(LinkSpec {
        name: name.clone(),
        inertial: InertialSpec {
            mass_kg,
            origin_xyz: com_pos,
            inertia,
        },
        collision: CollisionEnvelope {
            origin_xyz: geom_pos,
            geometry,
        },
    });

    if let Some(parent) = parent_link {
        let joint_node =
            body.child("joint")
                .ok_or_else(|| ModelValidationError::MalformedDocument {
                    reason: format!("corpo filho {name:?} sem <joint> no MJCF"),
                })?;
        let jname = joint_node.attr("name")?.to_string();
        let jtype = joint_node.attr("type")?;
        if jtype != "hinge" {
            return Err(ModelValidationError::MalformedDocument {
                reason: format!(
                    "tipo de junta MJCF não suportado em {jname:?}: esperado \"hinge\", encontrado {jtype:?}"
                ),
            });
        }
        let idx = joints.len();
        let id =
            joint_id_from_name(&jname).ok_or_else(|| ModelValidationError::JointNameMismatch {
                index: idx,
                expected: CANONICAL_JOINT_ACTUATOR_IDS
                    .get(idx)
                    .copied()
                    .unwrap_or("<fora_de_faixa>")
                    .to_string(),
                actual: jname.clone(),
            })?;
        let axis = parse_vec_n::<3>(joint_node.attr("axis")?, &jname, "joint.axis")?;
        let range = parse_vec_n::<2>(joint_node.attr("range")?, &jname, "joint.range")?;
        let damping = parse_f64(joint_node.attr("damping")?, &jname, "joint.damping")?;
        let friction = parse_f64(
            joint_node.attr("frictionloss")?,
            &jname,
            "joint.frictionloss",
        )?;
        let &(max_torque, max_vel) =
            motor_limits
                .get(&jname)
                .ok_or_else(|| ModelValidationError::MalformedDocument {
                    reason: format!("atuador <motor> ausente para junta MJCF {jname:?}"),
                })?;
        let base_temp = ActuatorMap::humanoid_33dof()
            .spec(id)
            .limits
            .max_temperature_c;
        joints.push(JointKinematicSpec {
            id,
            name: jname,
            group: id.group(),
            joint_type: KinematicJointType::Revolute,
            parent_link: parent.to_string(),
            child_link: name.clone(),
            origin_xyz: body_pos,
            axis,
            limits: JointLimits {
                min_position_rad: range[0] as f32,
                max_position_rad: range[1] as f32,
                max_velocity_rad_s: max_vel as f32,
                max_torque_nm: max_torque as f32,
                max_temperature_c: base_temp,
            },
            damping_nms_rad: damping,
            friction_nm: friction,
        });
    }

    for child in &body.children {
        if child.tag == "body" {
            collect_mjcf_body(child, Some(&name), motor_limits, links, joints)?;
        }
    }
    Ok(())
}

/// Configuração determinística para exportação cinemática URDF do humanóide de 33 DOF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KinematicExportConfig {
    /// Nome do robô declarado no elemento raiz `<robot name="...">`.
    pub robot_name: String,
    /// Inclui blocos `<inertial>` antropométricos em cada `<link>`.
    pub include_inertial: bool,
    /// Amortecimento viscoso padrão (`<dynamics damping="..."/>`) por junta (N·m·s/rad).
    pub default_damping: f64,
    /// Atrito estático padrão (`<dynamics friction="..."/>`) por junta (N·m).
    pub default_friction: f64,
}

impl Default for KinematicExportConfig {
    fn default() -> Self {
        Self {
            robot_name: CANONICAL_MODEL_NAME.to_string(),
            include_inertial: true,
            default_damping: 0.1,
            default_friction: 0.05,
        }
    }
}

fn escape_xml_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn sanitize_non_negative(value: f64) -> f64 {
    if value.is_finite() && value >= 0.0 {
        value
    } else {
        0.0
    }
}

const fn group_label(group: ActuatorGroup) -> &'static str {
    match group {
        ActuatorGroup::UpperBody => "upper_body",
        ActuatorGroup::LowerBody => "lower_body",
    }
}

/// Exporta de forma determinística o modelo URDF 1.0 completo (33 juntas `revolute`,
/// 34 links com `<inertial>` e `<collision>`) diretamente a partir de
/// [`KinematicModel33Dof::canonical`].
pub fn export_humanoid_33dof_urdf(config: &KinematicExportConfig) -> String {
    let canonical = KinematicModel33Dof::canonical();
    if *config == KinematicExportConfig::default() {
        return canonical.to_urdf_xml();
    }

    let robot_name = if config.robot_name.trim().is_empty() {
        CANONICAL_MODEL_NAME.to_string()
    } else {
        escape_xml_attr(config.robot_name.trim())
    };
    let damping = sanitize_non_negative(config.default_damping);
    let friction = sanitize_non_negative(config.default_friction);

    let mut out = String::with_capacity(24 * 1024);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<robot name=\"{}\" arkhe_dof_count=\"{}\" arkhe_upper_dof=\"{}\" arkhe_lower_dof=\"{}\">",
        robot_name, DOF_COUNT, UPPER_DOF_COUNT, LOWER_DOF_COUNT
    );
    for link in &canonical.links {
        let _ = writeln!(out, "  <link name=\"{}\">", link.name);
        if config.include_inertial {
            out.push_str("    <inertial>\n");
            let _ = writeln!(
                out,
                "      <origin xyz=\"{:.6} {:.6} {:.6}\" rpy=\"0 0 0\"/>",
                link.inertial.origin_xyz[0],
                link.inertial.origin_xyz[1],
                link.inertial.origin_xyz[2]
            );
            let _ = writeln!(out, "      <mass value=\"{:.6}\"/>", link.inertial.mass_kg);
            let _ = writeln!(
                out,
                "      <inertia ixx=\"{:.8}\" ixy=\"{:.8}\" ixz=\"{:.8}\" iyy=\"{:.8}\" iyz=\"{:.8}\" izz=\"{:.8}\"/>",
                link.inertial.inertia.ixx,
                link.inertial.inertia.ixy,
                link.inertial.inertia.ixz,
                link.inertial.inertia.iyy,
                link.inertial.inertia.iyz,
                link.inertial.inertia.izz
            );
            out.push_str("    </inertial>\n");
        }
        out.push_str("    <collision>\n");
        let _ = writeln!(
            out,
            "      <origin xyz=\"{:.6} {:.6} {:.6}\" rpy=\"0 0 0\"/>",
            link.collision.origin_xyz[0],
            link.collision.origin_xyz[1],
            link.collision.origin_xyz[2]
        );
        out.push_str("      <geometry>\n");
        match link.collision.geometry {
            CollisionGeometry::Box { size_xyz } => {
                let _ = writeln!(
                    out,
                    "        <box size=\"{:.6} {:.6} {:.6}\"/>",
                    size_xyz[0], size_xyz[1], size_xyz[2]
                );
            }
            CollisionGeometry::Cylinder { radius_m, length_m } => {
                let _ = writeln!(
                    out,
                    "        <cylinder radius=\"{:.6}\" length=\"{:.6}\"/>",
                    radius_m, length_m
                );
            }
            CollisionGeometry::Sphere { radius_m } => {
                let _ = writeln!(out, "        <sphere radius=\"{:.6}\"/>", radius_m);
            }
        }
        out.push_str("      </geometry>\n");
        out.push_str("    </collision>\n");
        out.push_str("  </link>\n");
    }

    for joint in &canonical.joints {
        let _ = writeln!(
            out,
            "  <joint name=\"{}\" type=\"revolute\" arkhe_index=\"{}\" arkhe_group=\"{}\">",
            joint.name,
            joint.id.index(),
            group_label(joint.group)
        );
        let _ = writeln!(out, "    <parent link=\"{}\"/>", joint.parent_link);
        let _ = writeln!(out, "    <child link=\"{}\"/>", joint.child_link);
        let _ = writeln!(
            out,
            "    <origin xyz=\"{:.6} {:.6} {:.6}\" rpy=\"0 0 0\"/>",
            joint.origin_xyz[0], joint.origin_xyz[1], joint.origin_xyz[2]
        );
        let _ = writeln!(
            out,
            "    <axis xyz=\"{:.6} {:.6} {:.6}\"/>",
            joint.axis[0], joint.axis[1], joint.axis[2]
        );
        let _ = writeln!(
            out,
            "    <limit lower=\"{:.6}\" upper=\"{:.6}\" effort=\"{:.6}\" velocity=\"{:.6}\"/>",
            joint.limits.min_position_rad,
            joint.limits.max_position_rad,
            joint.limits.max_torque_nm,
            joint.limits.max_velocity_rad_s
        );
        let _ = writeln!(
            out,
            "    <dynamics damping=\"{damping:.6}\" friction=\"{friction:.6}\"/>"
        );
        out.push_str("  </joint>\n");
    }

    out.push_str("</robot>\n");
    out
}

/// Exporta de forma determinística o modelo MJCF XML completo a partir de
/// [`KinematicModel33Dof::canonical`].
pub fn export_humanoid_33dof_mjcf() -> String {
    KinematicModel33Dof::canonical().to_mjcf_xml()
}

/// Exporta o mapa canônico [`crate::ActuatorMap::humanoid_33dof`] em formato JSON
/// determinístico para validação cruzada externa (ex.: `scripts/verify_urdf_parity.py`).
pub fn export_humanoid_33dof_actuator_map_json() -> String {
    let map = ActuatorMap::humanoid_33dof();
    let canonical = KinematicModel33Dof::canonical();
    let mut out = String::with_capacity(8 * 1024);
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema_version\": \"arkhe-actuator-map/v1\",");
    let _ = writeln!(out, "  \"root_link\": \"{CANONICAL_ROOT_LINK}\",");
    let _ = writeln!(out, "  \"dof_count\": {DOF_COUNT},");
    let _ = writeln!(out, "  \"upper_dof_count\": {UPPER_DOF_COUNT},");
    let _ = writeln!(out, "  \"lower_dof_count\": {LOWER_DOF_COUNT},");
    let _ = writeln!(out, "  \"joints\": [");
    for (idx, joint) in canonical.joints.iter().enumerate() {
        let spec = map.spec(joint.id);
        let comma = if idx + 1 < DOF_COUNT { "," } else { "" };
        let _ = writeln!(out, "    {{");
        let _ = writeln!(out, "      \"index\": {},", spec.id.index());
        let _ = writeln!(out, "      \"name\": \"{}\",", spec.id.name());
        let _ = writeln!(out, "      \"station_alias\": {},", spec.station_alias);
        let _ = writeln!(out, "      \"group\": \"{}\",", group_label(spec.group));
        let _ = writeln!(out, "      \"parent_link\": \"{}\",", joint.parent_link);
        let _ = writeln!(out, "      \"child_link\": \"{}\",", joint.child_link);
        let _ = writeln!(
            out,
            "      \"axis\": [{}, {}, {}],",
            joint.axis[0].round() as i8,
            joint.axis[1].round() as i8,
            joint.axis[2].round() as i8
        );
        let _ = writeln!(out, "      \"limits\": {{");
        let _ = writeln!(
            out,
            "        \"min_position_rad\": {:.6},",
            spec.limits.min_position_rad
        );
        let _ = writeln!(
            out,
            "        \"max_position_rad\": {:.6},",
            spec.limits.max_position_rad
        );
        let _ = writeln!(
            out,
            "        \"max_velocity_rad_s\": {:.6},",
            spec.limits.max_velocity_rad_s
        );
        let _ = writeln!(
            out,
            "        \"max_torque_nm\": {:.6},",
            spec.limits.max_torque_nm
        );
        let _ = writeln!(
            out,
            "        \"max_temperature_c\": {:.6}",
            spec.limits.max_temperature_c
        );
        let _ = writeln!(out, "      }}");
        let _ = writeln!(out, "    }}{comma}");
    }
    let _ = writeln!(out, "  ]");
    let _ = writeln!(out, "}}");
    out
}

#[cfg(test)]
mod export_tests {
    use super::*;

    #[test]
    fn urdf_export_is_deterministic_and_matches_canonical_model() {
        let cfg = KinematicExportConfig::default();
        let first = export_humanoid_33dof_urdf(&cfg);
        let second = export_humanoid_33dof_urdf(&cfg);
        assert_eq!(first, second);
        assert_eq!(first, KinematicModel33Dof::canonical().to_urdf_xml());

        let map = ActuatorMap::humanoid_33dof();
        for spec in map.specs() {
            let needle = format!("<joint name=\"{}\" type=\"revolute\"", spec.id.name());
            assert!(
                first.contains(&needle),
                "junta canônica ausente no URDF: {}",
                spec.id.name()
            );
        }
        assert_eq!(first.matches("<joint ").count(), DOF_COUNT);
        assert_eq!(first.matches("<link ").count(), DOF_COUNT + 1);
        assert_eq!(first.matches("<collision>").count(), DOF_COUNT + 1);
    }

    #[test]
    fn urdf_export_escapes_robot_name_and_sanitizes_non_finite_dynamics() {
        let cfg = KinematicExportConfig {
            robot_name: "arkhe<\"humanoid&33'>".to_string(),
            include_inertial: false,
            default_damping: f64::NAN,
            default_friction: -3.0,
        };
        let urdf = export_humanoid_33dof_urdf(&cfg);
        assert!(urdf.contains("<robot name=\"arkhe&lt;&quot;humanoid&amp;33&apos;&gt;\""));
        assert!(urdf.contains("<dynamics damping=\"0.000000\" friction=\"0.000000\"/>"));
        assert!(!urdf.contains("<inertial>"));
        assert!(urdf.contains("<collision>"));
    }

    #[test]
    fn actuator_map_json_contains_all_33_canonical_joints() {
        let json = export_humanoid_33dof_actuator_map_json();
        assert!(json.contains("\"dof_count\": 33"));
        assert!(json.contains("\"upper_dof_count\": 18"));
        assert!(json.contains("\"lower_dof_count\": 15"));
        assert!(json.contains("\"root_link\": \"base_link\""));
        for id in JointId::ALL {
            assert!(json.contains(&format!("\"name\": \"{}\"", id.name())));
        }
    }

    #[test]
    fn validate_parity_rejects_kinematic_cycle_in_o_v_plus_e() {
        let map = ActuatorMap::humanoid_33dof();
        let mcu_limits = KinematicModel33Dof::safety_limits_from_actuator_map(&map);
        let mut cyclic = KinematicModel33Dof::canonical_humanoid_33dof();
        // Cria ciclo torso_yaw_link -> torso_pitch_link -> torso_yaw_link
        cyclic.joints[0].parent_link = "torso_pitch_link".to_string();
        assert!(matches!(
            cyclic.validate_parity(&map, &mcu_limits),
            Err(ModelValidationError::MalformedDocument { .. })
        ));
    }
}
