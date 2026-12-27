//! Contratos públicos de paridade cinemática e dinâmica entre os modelos canônicos
//! URDF (`docs/humanoid/models/humanoid_33dof.urdf`), MJCF
//! (`docs/humanoid/models/humanoid_33dof.mjcf`) e [`crate::ActuatorMap::humanoid_33dof`].

use crate::actuators::ActuatorMap;
use crate::kinematics::{
    validate_kinematic_tree_acyclicity, KinematicParityInvariants, ModelValidationError,
    ParsedKinematicModel33Dof,
};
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

/// Validador determinístico sem dependências externas para paridade URDF/MJCF/ActuatorMap.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicKinematicParityValidator;

impl KinematicModelSpec {
    /// Constrói [`KinematicModelSpec`] a partir da saída do parser único [`ParsedKinematicModel33Dof`].
    pub fn from_parsed(
        parsed: ParsedKinematicModel33Dof,
        format: ModelFormat,
    ) -> Result<Self, ParityViolation> {
        if parsed.root_link.is_empty() {
            return Err(ParityViolation::CycleOrDisconnectedTree {
                format,
                detail: "nenhum link raiz encontrado na árvore cinemática".to_string(),
            });
        }

        let links = parsed
            .links
            .into_iter()
            .map(|l| LinkInertialSpec {
                name: l.name,
                mass_kg: l.mass_kg,
                diagonal_inertia_kg_m2: [l.inertia.ixx, l.inertia.iyy, l.inertia.izz],
            })
            .collect();

        let joints = parsed
            .joints
            .into_iter()
            .map(|j| KinematicJointSpec {
                name: j.name,
                parent_link: j.parent_link,
                child_link: j.child_link,
                axis: j.axis,
                min_position_rad: j.min_position_rad,
                max_position_rad: j.max_position_rad,
                max_velocity_rad_s: j.max_velocity_rad_s,
                max_torque_nm: j.max_torque_nm,
            })
            .collect();

        Ok(Self {
            model_name: parsed.model_name,
            format,
            root_link: parsed.root_link,
            links,
            joints,
        })
    }

    /// Analisa um documento URDF em XML utilizando o parser único de [`crate::kinematics`].
    pub fn from_urdf_str(xml: &str) -> Result<Self, ParityViolation> {
        let parsed = ParsedKinematicModel33Dof::parse_urdf(xml)
            .map_err(|err| map_parse_error(err, ModelFormat::Urdf))?;
        Self::from_parsed(parsed, ModelFormat::Urdf)
    }

    /// Analisa um documento MJCF (MuJoCo XML) utilizando o parser único de [`crate::kinematics`].
    pub fn from_mjcf_str(xml: &str) -> Result<Self, ParityViolation> {
        let parsed = ParsedKinematicModel33Dof::parse_mjcf(xml)
            .map_err(|err| map_parse_error(err, ModelFormat::Mjcf))?;
        Self::from_parsed(parsed, ModelFormat::Mjcf)
    }
}

fn map_parse_error(err: ModelValidationError, format: ModelFormat) -> ParityViolation {
    match err {
        ModelValidationError::InvalidMass { link, mass_kg } => ParityViolation::InvalidInertial {
            format,
            link,
            detail: format!("massa inválida ou ausente: {mass_kg}"),
        },
        ModelValidationError::InvalidInertia { link, reason } => ParityViolation::InvalidInertial {
            format,
            link,
            detail: reason,
        },
        ModelValidationError::MissingRootLink { actual, .. } => {
            ParityViolation::CycleOrDisconnectedTree {
                format,
                detail: format!("nenhum corpo raiz encontrado: {actual}"),
            }
        }
        other => ParityViolation::ParseError {
            format,
            detail: other.to_string(),
        },
    }
}

impl KinematicParityValidator for DeterministicKinematicParityValidator {
    fn validate_pair(
        &self,
        urdf: &KinematicModelSpec,
        mjcf: &KinematicModelSpec,
        actuator_map: &ActuatorMap,
    ) -> Result<(), Vec<ParityViolation>> {
        let mut violations = Vec::new();
        validate_single_model(urdf, actuator_map, &mut violations);
        validate_single_model(mjcf, actuator_map, &mut violations);
        validate_cross_model_parity(urdf, mjcf, &mut violations);
        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }
}

/// Analisa e valida a paridade completa entre strings URDF, MJCF e um [`ActuatorMap`].
pub fn validate_urdf_mjcf_parity(
    urdf_xml: &str,
    mjcf_xml: &str,
    actuator_map: &ActuatorMap,
) -> Result<(KinematicModelSpec, KinematicModelSpec), Vec<ParityViolation>> {
    let mut parse_errors = Vec::new();
    let urdf = match KinematicModelSpec::from_urdf_str(urdf_xml) {
        Ok(spec) => Some(spec),
        Err(err) => {
            parse_errors.push(err);
            None
        }
    };
    let mjcf = match KinematicModelSpec::from_mjcf_str(mjcf_xml) {
        Ok(spec) => Some(spec),
        Err(err) => {
            parse_errors.push(err);
            None
        }
    };
    if !parse_errors.is_empty() {
        return Err(parse_errors);
    }

    let urdf = urdf.expect("urdf analisado sem erros");
    let mjcf = mjcf.expect("mjcf analisado sem erros");
    let validator = DeterministicKinematicParityValidator;
    validator.validate_pair(&urdf, &mjcf, actuator_map)?;
    Ok((urdf, mjcf))
}

/// Valida os artefatos canônicos versionados (`docs/humanoid/models/humanoid_33dof.urdf` e
/// `docs/humanoid/models/humanoid_33dof.mjcf`) contra [`ActuatorMap::humanoid_33dof`].
pub fn validate_canonical_humanoid_33dof_models(
) -> Result<(KinematicModelSpec, KinematicModelSpec), Vec<ParityViolation>> {
    let actuator_map = ActuatorMap::humanoid_33dof();
    validate_urdf_mjcf_parity(
        CANONICAL_HUMANOID_33DOF_URDF,
        CANONICAL_HUMANOID_33DOF_MJCF,
        &actuator_map,
    )
}

fn validate_single_model(
    model: &KinematicModelSpec,
    actuator_map: &ActuatorMap,
    violations: &mut Vec<ParityViolation>,
) {
    use arkhe_safety_core::CANONICAL_JOINT_ACTUATOR_IDS;
    use std::collections::{BTreeMap, BTreeSet};

    let format = model.format;
    let invariants = KinematicParityInvariants::from_actuator_map(actuator_map);

    if model.joints.len() != CANONICAL_JOINT_ACTUATOR_IDS.len() {
        violations.push(ParityViolation::JointCountMismatch {
            format,
            expected: CANONICAL_JOINT_ACTUATOR_IDS.len(),
            actual: model.joints.len(),
        });
    }

    // 1. Links e inércias finitas (> 0) indexados em O(V) via BTreeSet
    let mut link_set: BTreeSet<&str> = BTreeSet::new();
    let mut unique_link_names: Vec<&str> = Vec::with_capacity(model.links.len());
    for link in &model.links {
        if !link_set.insert(link.name.as_str()) {
            violations.push(ParityViolation::DuplicateLink {
                format,
                link: link.name.clone(),
            });
        } else {
            unique_link_names.push(link.name.as_str());
        }
        if !link.mass_kg.is_finite() || link.mass_kg <= 0.0 {
            violations.push(ParityViolation::InvalidInertial {
                format,
                link: link.name.clone(),
                detail: format!("massa deve ser finita e > 0, encontrado {}", link.mass_kg),
            });
        }
        for (axis_name, inertia_val) in ["ixx", "iyy", "izz"]
            .into_iter()
            .zip(link.diagonal_inertia_kg_m2)
        {
            if !inertia_val.is_finite() || inertia_val <= 0.0 {
                violations.push(ParityViolation::InvalidInertial {
                    format,
                    link: link.name.clone(),
                    detail: format!(
                        "inércia diagonal {axis_name} deve ser finita e > 0, encontrado {inertia_val}"
                    ),
                });
            }
        }
    }

    // 2. Catálogo de juntas canônicas, eixos unitários e limites via KinematicParityInvariants
    let mut joint_map: BTreeMap<&str, &KinematicJointSpec> = BTreeMap::new();

    for joint in &model.joints {
        if joint_map.insert(joint.name.as_str(), joint).is_some() {
            violations.push(ParityViolation::DuplicateJoint {
                format,
                joint: joint.name.clone(),
            });
        }
        if invariants.spec_by_name(joint.name.as_str()).is_none() {
            violations.push(ParityViolation::UnknownJoint {
                format,
                joint: joint.name.clone(),
            });
        }

        if !link_set.contains(joint.parent_link.as_str()) {
            violations.push(ParityViolation::MissingLink {
                format,
                joint: joint.name.clone(),
                link: joint.parent_link.clone(),
            });
        }
        if !link_set.contains(joint.child_link.as_str()) {
            violations.push(ParityViolation::MissingLink {
                format,
                joint: joint.name.clone(),
                link: joint.child_link.clone(),
            });
        }

        let norm_sq = joint.axis[0] * joint.axis[0]
            + joint.axis[1] * joint.axis[1]
            + joint.axis[2] * joint.axis[2];
        if !joint.axis.iter().all(|v| v.is_finite()) || (norm_sq.sqrt() - 1.0).abs() > 1e-6 {
            violations.push(ParityViolation::InvalidAxis {
                format,
                joint: joint.name.clone(),
                axis: joint.axis,
            });
        }

        if let Some(spec) = invariants.spec_by_name(joint.name.as_str()) {
            check_limit_f32(
                format,
                &joint.name,
                "min_position_rad",
                spec.limits.min_position_rad,
                joint.min_position_rad,
                violations,
            );
            check_limit_f32(
                format,
                &joint.name,
                "max_position_rad",
                spec.limits.max_position_rad,
                joint.max_position_rad,
                violations,
            );
            check_limit_f32(
                format,
                &joint.name,
                "max_velocity_rad_s",
                spec.limits.max_velocity_rad_s,
                joint.max_velocity_rad_s,
                violations,
            );
            check_limit_f32(
                format,
                &joint.name,
                "max_torque_nm",
                spec.limits.max_torque_nm,
                joint.max_torque_nm,
                violations,
            );
        }
    }

    for &canonical_name in &CANONICAL_JOINT_ACTUATOR_IDS {
        if !joint_map.contains_key(canonical_name) {
            violations.push(ParityViolation::MissingCanonicalJoint {
                format,
                joint: canonical_name.to_string(),
            });
        }
    }

    // 3. Integridade da árvore cinemática em O(V + E) via helper canônico de kinematics.rs
    let edges = model
        .joints
        .iter()
        .map(|j| (j.parent_link.as_str(), j.child_link.as_str()));
    if let Err(detail) =
        validate_kinematic_tree_acyclicity(&unique_link_names, model.root_link.as_str(), edges)
    {
        violations.push(ParityViolation::CycleOrDisconnectedTree { format, detail });
    }
}

fn validate_cross_model_parity(
    urdf: &KinematicModelSpec,
    mjcf: &KinematicModelSpec,
    violations: &mut Vec<ParityViolation>,
) {
    use std::collections::BTreeMap;

    if urdf.root_link != mjcf.root_link {
        violations.push(ParityViolation::KinematicTreeMismatch {
            joint: "<root>".to_string(),
            urdf_parent: String::new(),
            urdf_child: urdf.root_link.clone(),
            mjcf_parent: String::new(),
            mjcf_child: mjcf.root_link.clone(),
        });
    }

    let mjcf_joints: BTreeMap<&str, &KinematicJointSpec> =
        mjcf.joints.iter().map(|j| (j.name.as_str(), j)).collect();

    for u in &urdf.joints {
        let Some(m) = mjcf_joints.get(u.name.as_str()) else {
            continue;
        };

        if u.parent_link != m.parent_link || u.child_link != m.child_link {
            violations.push(ParityViolation::KinematicTreeMismatch {
                joint: u.name.clone(),
                urdf_parent: u.parent_link.clone(),
                urdf_child: u.child_link.clone(),
                mjcf_parent: m.parent_link.clone(),
                mjcf_child: m.child_link.clone(),
            });
        }

        if u.axis
            .iter()
            .zip(m.axis.iter())
            .any(|(a, b)| !a.is_finite() || !b.is_finite() || (a - b).abs() > 1e-9)
        {
            violations.push(ParityViolation::AxisMismatch {
                joint: u.name.clone(),
                urdf_axis: u.axis,
                mjcf_axis: m.axis,
            });
        }

        for (field, u_val, m_val) in [
            ("min_position_rad", u.min_position_rad, m.min_position_rad),
            ("max_position_rad", u.max_position_rad, m.max_position_rad),
            (
                "max_velocity_rad_s",
                u.max_velocity_rad_s,
                m.max_velocity_rad_s,
            ),
            ("max_torque_nm", u.max_torque_nm, m.max_torque_nm),
        ] {
            if !u_val.is_finite() || !m_val.is_finite() || (u_val - m_val).abs() > 1e-9 {
                violations.push(ParityViolation::CrossModelLimitMismatch {
                    joint: u.name.clone(),
                    field: field.to_string(),
                    urdf_value: u_val,
                    mjcf_value: m_val,
                });
            }
        }
    }

    let mjcf_links: BTreeMap<&str, &LinkInertialSpec> =
        mjcf.links.iter().map(|l| (l.name.as_str(), l)).collect();

    for u_link in &urdf.links {
        let Some(m_link) = mjcf_links.get(u_link.name.as_str()) else {
            violations.push(ParityViolation::MissingLink {
                format: ModelFormat::Mjcf,
                joint: "<cross_model>".to_string(),
                link: u_link.name.clone(),
            });
            continue;
        };

        if !u_link.mass_kg.is_finite()
            || !m_link.mass_kg.is_finite()
            || (u_link.mass_kg - m_link.mass_kg).abs() > 1e-9
        {
            violations.push(ParityViolation::InertialMismatch {
                link: u_link.name.clone(),
                field: "mass_kg".to_string(),
                urdf_value: u_link.mass_kg,
                mjcf_value: m_link.mass_kg,
            });
        }

        for (field, u_val, m_val) in ["ixx", "iyy", "izz"]
            .into_iter()
            .zip(u_link.diagonal_inertia_kg_m2)
            .zip(m_link.diagonal_inertia_kg_m2)
            .map(|((f, u), m)| (f, u, m))
        {
            if !u_val.is_finite() || !m_val.is_finite() || (u_val - m_val).abs() > 1e-9 {
                violations.push(ParityViolation::InertialMismatch {
                    link: u_link.name.clone(),
                    field: field.to_string(),
                    urdf_value: u_val,
                    mjcf_value: m_val,
                });
            }
        }
    }
}

fn check_limit_f32(
    format: ModelFormat,
    joint: &str,
    field: &str,
    expected: f32,
    actual: f64,
    violations: &mut Vec<ParityViolation>,
) {
    if !actual.is_finite() || (actual as f32) != expected {
        violations.push(ParityViolation::LimitMismatch {
            format,
            joint: joint.to_string(),
            field: field.to_string(),
            expected: f64::from(expected),
            actual,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_models_pass_deterministic_parity_validator() {
        let (urdf, mjcf) = validate_canonical_humanoid_33dof_models()
            .expect("modelos canônicos URDF/MJCF devem satisfazer paridade estrita");
        assert_eq!(urdf.joints.len(), 33);
        assert_eq!(mjcf.joints.len(), 33);
        assert_eq!(urdf.links.len(), 34);
        assert_eq!(mjcf.links.len(), 34);
    }

    #[test]
    fn tampered_torque_limit_triggers_limit_and_cross_model_violation() {
        let tampered_urdf = CANONICAL_HUMANOID_33DOF_URDF.replacen(
            r#"<limit lower="-0.050000" upper="2.350000" effort="200.000000" velocity="8.500000"/>"#,
            r#"<limit lower="-0.050000" upper="2.350000" effort="199.000000" velocity="8.500000"/>"#,
            1,
        );
        assert_ne!(tampered_urdf, CANONICAL_HUMANOID_33DOF_URDF);
        let err = validate_urdf_mjcf_parity(
            &tampered_urdf,
            CANONICAL_HUMANOID_33DOF_MJCF,
            &ActuatorMap::humanoid_33dof(),
        )
        .expect_err("adulteração de limite de torque deve falhar");
        assert!(err.iter().any(|v| matches!(
            v,
            ParityViolation::LimitMismatch {
                format: ModelFormat::Urdf,
                joint,
                field,
                ..
            } if joint == "left_knee_pitch" && field == "max_torque_nm"
        )));
    }

    #[test]
    fn tampered_axis_triggers_axis_mismatch() {
        let tampered_mjcf = CANONICAL_HUMANOID_33DOF_MJCF.replacen(
            r#"<joint name="left_knee_pitch" type="hinge" axis="0.000000 1.000000 0.000000""#,
            r#"<joint name="left_knee_pitch" type="hinge" axis="1.000000 0.000000 0.000000""#,
            1,
        );
        assert_ne!(tampered_mjcf, CANONICAL_HUMANOID_33DOF_MJCF);
        let err = validate_urdf_mjcf_parity(
            CANONICAL_HUMANOID_33DOF_URDF,
            &tampered_mjcf,
            &ActuatorMap::humanoid_33dof(),
        )
        .expect_err("adulteração de eixo deve falhar");
        assert!(err.iter().any(|v| matches!(
            v,
            ParityViolation::AxisMismatch { joint, .. } if joint == "left_knee_pitch"
        )));
    }

    #[test]
    fn non_positive_mass_is_rejected_fail_closed() {
        let tampered_urdf = CANONICAL_HUMANOID_33DOF_URDF.replacen(
            r#"<mass value="4.000000"/>"#,
            r#"<mass value="0.000000"/>"#,
            1,
        );
        assert_ne!(tampered_urdf, CANONICAL_HUMANOID_33DOF_URDF);
        let err = validate_urdf_mjcf_parity(
            &tampered_urdf,
            CANONICAL_HUMANOID_33DOF_MJCF,
            &ActuatorMap::humanoid_33dof(),
        )
        .expect_err("massa não positiva deve falhar");
        assert!(err.iter().any(|v| matches!(
            v,
            ParityViolation::InvalidInertial {
                format: ModelFormat::Urdf,
                ..
            }
        )));
    }

    #[test]
    fn tampered_mass_or_inertia_triggers_cross_model_inertial_mismatch() {
        let tampered_mjcf =
            CANONICAL_HUMANOID_33DOF_MJCF.replacen(r#"mass="4.000000""#, r#"mass="4.500000""#, 1);
        assert_ne!(tampered_mjcf, CANONICAL_HUMANOID_33DOF_MJCF);
        let err = validate_urdf_mjcf_parity(
            CANONICAL_HUMANOID_33DOF_URDF,
            &tampered_mjcf,
            &ActuatorMap::humanoid_33dof(),
        )
        .expect_err("divergência de massa entre URDF e MJCF deve falhar fechado");
        assert!(err.iter().any(|v| matches!(
            v,
            ParityViolation::InertialMismatch { link, field, .. }
                if link == "base_link" && field == "mass_kg"
        )));
    }

    #[test]
    fn tampered_parent_child_tree_is_rejected() {
        let tampered_urdf = CANONICAL_HUMANOID_33DOF_URDF.replacen(
            r#"<parent link="torso_link"/>
    <child link="neck_yaw_link"/>"#,
            r#"<parent link="pelvis_link"/>
    <child link="neck_yaw_link"/>"#,
            1,
        );
        assert_ne!(tampered_urdf, CANONICAL_HUMANOID_33DOF_URDF);
        let err = validate_urdf_mjcf_parity(
            &tampered_urdf,
            CANONICAL_HUMANOID_33DOF_MJCF,
            &ActuatorMap::humanoid_33dof(),
        )
        .expect_err("divergência pai/filho entre URDF e MJCF deve falhar");
        assert!(err.iter().any(|v| matches!(
            v,
            ParityViolation::KinematicTreeMismatch { joint, .. } if joint == "neck_yaw"
        )));
    }
}
