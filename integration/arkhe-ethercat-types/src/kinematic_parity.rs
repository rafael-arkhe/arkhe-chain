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

/// Validador determinístico sem dependências externas para paridade URDF/MJCF/ActuatorMap.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicKinematicParityValidator;

impl KinematicModelSpec {
    /// Analisa um documento URDF em XML e extrai links, inércias e juntas revolutas.
    pub fn from_urdf_str(xml: &str) -> Result<Self, ParityViolation> {
        let tokens = tokenize_xml(xml, ModelFormat::Urdf)?;
        let mut model_name = String::new();
        let mut links: Vec<LinkInertialSpec> = Vec::new();
        let mut joints: Vec<KinematicJointSpec> = Vec::new();

        let mut current_link: Option<UrdfLinkBuilder> = None;
        let mut in_inertial = false;
        let mut current_joint: Option<UrdfJointBuilder> = None;

        for token in tokens {
            match token {
                XmlToken::Start {
                    name,
                    attrs,
                    self_closing,
                } => match name.as_str() {
                    "robot" => {
                        if let Some(n) = attrs.get("name") {
                            model_name = n.clone();
                        }
                    }
                    "link" => {
                        let link_name = require_attr(&attrs, "name", "link", ModelFormat::Urdf)?;
                        let builder = UrdfLinkBuilder {
                            name: link_name,
                            mass_kg: None,
                            diagonal_inertia_kg_m2: None,
                        };
                        if self_closing {
                            links.push(builder.finish()?);
                        } else {
                            current_link = Some(builder);
                        }
                    }
                    "inertial" if current_link.is_some() => {
                        if !self_closing {
                            in_inertial = true;
                        }
                    }
                    "mass" if current_link.is_some() && in_inertial => {
                        let raw = require_attr(&attrs, "value", "mass", ModelFormat::Urdf)?;
                        let val = parse_f64(&raw, "mass/@value", ModelFormat::Urdf)?;
                        if let Some(link) = current_link.as_mut() {
                            link.mass_kg = Some(val);
                        }
                    }
                    "inertia" if current_link.is_some() && in_inertial => {
                        let ixx = parse_f64(
                            &require_attr(&attrs, "ixx", "inertia", ModelFormat::Urdf)?,
                            "inertia/@ixx",
                            ModelFormat::Urdf,
                        )?;
                        let iyy = parse_f64(
                            &require_attr(&attrs, "iyy", "inertia", ModelFormat::Urdf)?,
                            "inertia/@iyy",
                            ModelFormat::Urdf,
                        )?;
                        let izz = parse_f64(
                            &require_attr(&attrs, "izz", "inertia", ModelFormat::Urdf)?,
                            "inertia/@izz",
                            ModelFormat::Urdf,
                        )?;
                        if let Some(link) = current_link.as_mut() {
                            link.diagonal_inertia_kg_m2 = Some([ixx, iyy, izz]);
                        }
                    }
                    "joint" => {
                        let joint_name = require_attr(&attrs, "name", "joint", ModelFormat::Urdf)?;
                        let joint_type = require_attr(&attrs, "type", "joint", ModelFormat::Urdf)?;
                        if joint_type != "revolute" {
                            return Err(ParityViolation::ParseError {
                                format: ModelFormat::Urdf,
                                detail: format!(
                                    "junta '{joint_name}' possui tipo '{joint_type}' (esperado 'revolute')"
                                ),
                            });
                        }
                        if self_closing {
                            return Err(ParityViolation::ParseError {
                                format: ModelFormat::Urdf,
                                detail: format!("junta '{joint_name}' vazia sem elementos filhos"),
                            });
                        }
                        current_joint = Some(UrdfJointBuilder::new(joint_name));
                    }
                    "parent" if current_joint.is_some() => {
                        let parent = require_attr(&attrs, "link", "parent", ModelFormat::Urdf)?;
                        if let Some(joint) = current_joint.as_mut() {
                            joint.parent_link = Some(parent);
                        }
                    }
                    "child" if current_joint.is_some() => {
                        let child = require_attr(&attrs, "link", "child", ModelFormat::Urdf)?;
                        if let Some(joint) = current_joint.as_mut() {
                            joint.child_link = Some(child);
                        }
                    }
                    "axis" if current_joint.is_some() => {
                        let raw = require_attr(&attrs, "xyz", "axis", ModelFormat::Urdf)?;
                        let axis = parse_vec3(&raw, "axis/@xyz", ModelFormat::Urdf)?;
                        if let Some(joint) = current_joint.as_mut() {
                            joint.axis = Some(axis);
                        }
                    }
                    "limit" if current_joint.is_some() => {
                        let lower = parse_f64(
                            &require_attr(&attrs, "lower", "limit", ModelFormat::Urdf)?,
                            "limit/@lower",
                            ModelFormat::Urdf,
                        )?;
                        let upper = parse_f64(
                            &require_attr(&attrs, "upper", "limit", ModelFormat::Urdf)?,
                            "limit/@upper",
                            ModelFormat::Urdf,
                        )?;
                        let effort = parse_f64(
                            &require_attr(&attrs, "effort", "limit", ModelFormat::Urdf)?,
                            "limit/@effort",
                            ModelFormat::Urdf,
                        )?;
                        let velocity = parse_f64(
                            &require_attr(&attrs, "velocity", "limit", ModelFormat::Urdf)?,
                            "limit/@velocity",
                            ModelFormat::Urdf,
                        )?;
                        if let Some(joint) = current_joint.as_mut() {
                            joint.min_position_rad = Some(lower);
                            joint.max_position_rad = Some(upper);
                            joint.max_torque_nm = Some(effort);
                            joint.max_velocity_rad_s = Some(velocity);
                        }
                    }
                    _ => {}
                },
                XmlToken::End { name } => match name.as_str() {
                    "inertial" => {
                        in_inertial = false;
                    }
                    "link" => {
                        if let Some(builder) = current_link.take() {
                            links.push(builder.finish()?);
                        }
                        in_inertial = false;
                    }
                    "joint" => {
                        if let Some(builder) = current_joint.take() {
                            joints.push(builder.finish()?);
                        }
                    }
                    _ => {}
                },
            }
        }

        if model_name.is_empty() {
            return Err(ParityViolation::ParseError {
                format: ModelFormat::Urdf,
                detail: "elemento raiz <robot name=\"...\"> ausente".to_string(),
            });
        }

        let child_links: std::collections::HashSet<&str> =
            joints.iter().map(|j| j.child_link.as_str()).collect();
        let root_link = links
            .iter()
            .find(|l| !child_links.contains(l.name.as_str()))
            .map(|l| l.name.clone())
            .ok_or_else(|| ParityViolation::CycleOrDisconnectedTree {
                format: ModelFormat::Urdf,
                detail: "nenhum link raiz encontrado (todos os links são filhos)".to_string(),
            })?;

        Ok(Self {
            model_name,
            format: ModelFormat::Urdf,
            root_link,
            links,
            joints,
        })
    }

    /// Analisa um documento MJCF (MuJoCo XML) e extrai corpos, inércias, juntas e atuadores.
    pub fn from_mjcf_str(xml: &str) -> Result<Self, ParityViolation> {
        let tokens = tokenize_xml(xml, ModelFormat::Mjcf)?;
        let mut model_name = String::new();
        let mut links: Vec<LinkInertialSpec> = Vec::new();
        let mut raw_joints: Vec<MjcfJointBuilder> = Vec::new();
        let mut motor_limits: std::collections::BTreeMap<String, (f64, f64)> =
            std::collections::BTreeMap::new();

        let mut body_stack: Vec<MjcfBodyFrame> = Vec::new();
        let mut root_link: Option<String> = None;
        let mut in_actuator = false;

        for token in tokens {
            match token {
                XmlToken::Start {
                    name,
                    attrs,
                    self_closing,
                } => match name.as_str() {
                    "mujoco" => {
                        if let Some(m) = attrs.get("model") {
                            model_name = m.clone();
                        }
                    }
                    "body" => {
                        let body_name = require_attr(&attrs, "name", "body", ModelFormat::Mjcf)?;
                        let parent_name = body_stack.last().map(|f| f.name.clone());
                        if parent_name.is_none() && root_link.is_none() {
                            root_link = Some(body_name.clone());
                        }
                        let frame = MjcfBodyFrame {
                            name: body_name,
                            parent: parent_name,
                            mass_kg: None,
                            diagonal_inertia_kg_m2: None,
                        };
                        if self_closing {
                            links.push(frame.finish()?);
                        } else {
                            body_stack.push(frame);
                        }
                    }
                    "inertial" if !body_stack.is_empty() => {
                        let mass = parse_f64(
                            &require_attr(&attrs, "mass", "inertial", ModelFormat::Mjcf)?,
                            "inertial/@mass",
                            ModelFormat::Mjcf,
                        )?;
                        let diag = if let Some(raw_diag) = attrs.get("diaginertia") {
                            parse_vec3(raw_diag, "inertial/@diaginertia", ModelFormat::Mjcf)?
                        } else if let Some(raw_full) = attrs.get("fullinertia") {
                            let full =
                                parse_vec6(raw_full, "inertial/@fullinertia", ModelFormat::Mjcf)?;
                            [full[0], full[1], full[2]]
                        } else {
                            return Err(ParityViolation::ParseError {
                                format: ModelFormat::Mjcf,
                                detail: "atributo obrigatório 'diaginertia' ou 'fullinertia' ausente em <inertial>"
                                    .to_string(),
                            });
                        };
                        if let Some(frame) = body_stack.last_mut() {
                            frame.mass_kg = Some(mass);
                            frame.diagonal_inertia_kg_m2 = Some(diag);
                        }
                    }
                    "joint" if !body_stack.is_empty() => {
                        let joint_name = require_attr(&attrs, "name", "joint", ModelFormat::Mjcf)?;
                        let joint_type = attrs.get("type").map(String::as_str).unwrap_or("hinge");
                        if joint_type != "hinge" {
                            return Err(ParityViolation::ParseError {
                                format: ModelFormat::Mjcf,
                                detail: format!(
                                    "junta '{joint_name}' possui tipo '{joint_type}' (esperado 'hinge')"
                                ),
                            });
                        }
                        let axis = parse_vec3(
                            &require_attr(&attrs, "axis", "joint", ModelFormat::Mjcf)?,
                            "joint/@axis",
                            ModelFormat::Mjcf,
                        )?;
                        let range = parse_vec2(
                            &require_attr(&attrs, "range", "joint", ModelFormat::Mjcf)?,
                            "joint/@range",
                            ModelFormat::Mjcf,
                        )?;
                        let current_body =
                            body_stack
                                .last()
                                .ok_or_else(|| ParityViolation::ParseError {
                                    format: ModelFormat::Mjcf,
                                    detail: format!("junta '{joint_name}' fora de um <body>"),
                                })?;
                        let parent_link = current_body.parent.clone().ok_or_else(|| {
                            ParityViolation::ParseError {
                                format: ModelFormat::Mjcf,
                                detail: format!(
                                    "junta '{joint_name}' declarada no corpo raiz sem corpo pai"
                                ),
                            }
                        })?;
                        raw_joints.push(MjcfJointBuilder {
                            name: joint_name,
                            parent_link,
                            child_link: current_body.name.clone(),
                            axis,
                            min_position_rad: range[0],
                            max_position_rad: range[1],
                        });
                    }
                    "actuator" => {
                        if !self_closing {
                            in_actuator = true;
                        }
                    }
                    "motor" if in_actuator => {
                        let joint_name = require_attr(&attrs, "joint", "motor", ModelFormat::Mjcf)?;
                        let force_range = parse_vec2(
                            &require_attr(&attrs, "forcerange", "motor", ModelFormat::Mjcf)?,
                            "motor/@forcerange",
                            ModelFormat::Mjcf,
                        )?;
                        let ctrl_range = parse_vec2(
                            &require_attr(&attrs, "ctrlrange", "motor", ModelFormat::Mjcf)?,
                            "motor/@ctrlrange",
                            ModelFormat::Mjcf,
                        )?;
                        if (force_range[0] + force_range[1]).abs() > 1e-9
                            || (ctrl_range[0] + ctrl_range[1]).abs() > 1e-9
                            || (force_range[1] - ctrl_range[1]).abs() > 1e-9
                        {
                            return Err(ParityViolation::ParseError {
                                format: ModelFormat::Mjcf,
                                detail: format!(
                                    "motor da junta '{joint_name}' possui forcerange/ctrlrange assimétricos ou divergentes"
                                ),
                            });
                        }
                        let max_velocity = parse_f64(
                            &require_attr(&attrs, "user", "motor", ModelFormat::Mjcf)?,
                            "motor/@user",
                            ModelFormat::Mjcf,
                        )?;
                        motor_limits.insert(joint_name, (force_range[1], max_velocity));
                    }
                    _ => {}
                },
                XmlToken::End { name } => {
                    if name == "body" {
                        if let Some(frame) = body_stack.pop() {
                            links.push(frame.finish()?);
                        }
                    } else if name == "actuator" {
                        in_actuator = false;
                    }
                }
            }
        }

        if model_name.is_empty() {
            return Err(ParityViolation::ParseError {
                format: ModelFormat::Mjcf,
                detail: "elemento raiz <mujoco model=\"...\"> ausente".to_string(),
            });
        }

        let root_link = root_link.ok_or_else(|| ParityViolation::CycleOrDisconnectedTree {
            format: ModelFormat::Mjcf,
            detail: "nenhum corpo raiz encontrado em <worldbody>".to_string(),
        })?;

        let mut joints = Vec::with_capacity(raw_joints.len());
        for raw in raw_joints {
            let Some(&(max_torque_nm, max_velocity_rad_s)) = motor_limits.get(&raw.name) else {
                return Err(ParityViolation::ParseError {
                    format: ModelFormat::Mjcf,
                    detail: format!(
                        "atuador <motor joint=\"{}\"> ausente em <actuator>",
                        raw.name
                    ),
                });
            };
            joints.push(KinematicJointSpec {
                name: raw.name,
                parent_link: raw.parent_link,
                child_link: raw.child_link,
                axis: raw.axis,
                min_position_rad: raw.min_position_rad,
                max_position_rad: raw.max_position_rad,
                max_velocity_rad_s,
                max_torque_nm,
            });
        }

        Ok(Self {
            model_name,
            format: ModelFormat::Mjcf,
            root_link,
            links,
            joints,
        })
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
    use std::collections::{BTreeMap, BTreeSet, HashMap};

    const CANONICAL_LINKS: usize = 34;

    let format = model.format;

    if model.joints.len() != CANONICAL_JOINT_ACTUATOR_IDS.len() {
        violations.push(ParityViolation::JointCountMismatch {
            format,
            expected: CANONICAL_JOINT_ACTUATOR_IDS.len(),
            actual: model.joints.len(),
        });
    }

    // 1. Links e inércias finitas (> 0) indexados em O(V) via HashMap<&str, usize>
    let mut link_index: HashMap<&str, usize> = HashMap::with_capacity(model.links.len());
    let mut unique_link_names: Vec<&str> = Vec::with_capacity(model.links.len());
    for link in &model.links {
        if link_index.contains_key(link.name.as_str()) {
            violations.push(ParityViolation::DuplicateLink {
                format,
                link: link.name.clone(),
            });
        } else {
            let idx = unique_link_names.len();
            link_index.insert(link.name.as_str(), idx);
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

    // 2. Catálogo de juntas canônicas, eixos unitários e limites
    let canonical_set: BTreeSet<&str> = CANONICAL_JOINT_ACTUATOR_IDS.iter().copied().collect();
    let actuator_by_name: BTreeMap<&str, &crate::actuators::JointSpec> = actuator_map
        .specs()
        .iter()
        .map(|s| (s.id.name(), s))
        .collect();

    let node_count = unique_link_names.len();
    let mut joint_map: BTreeMap<&str, &KinematicJointSpec> = BTreeMap::new();
    let mut adjacency: Vec<Vec<usize>> = vec![Vec::new(); node_count];
    let mut in_degree_fixed = [0u8; CANONICAL_LINKS];
    let mut in_degree_extra: Vec<u8> = if node_count > CANONICAL_LINKS {
        vec![0u8; node_count]
    } else {
        Vec::new()
    };

    for joint in &model.joints {
        if joint_map.insert(joint.name.as_str(), joint).is_some() {
            violations.push(ParityViolation::DuplicateJoint {
                format,
                joint: joint.name.clone(),
            });
        }
        if !canonical_set.contains(joint.name.as_str()) {
            violations.push(ParityViolation::UnknownJoint {
                format,
                joint: joint.name.clone(),
            });
        }

        let parent_idx = link_index.get(joint.parent_link.as_str()).copied();
        let child_idx = link_index.get(joint.child_link.as_str()).copied();
        if parent_idx.is_none() {
            violations.push(ParityViolation::MissingLink {
                format,
                joint: joint.name.clone(),
                link: joint.parent_link.clone(),
            });
        }
        if child_idx.is_none() {
            violations.push(ParityViolation::MissingLink {
                format,
                joint: joint.name.clone(),
                link: joint.child_link.clone(),
            });
        }

        if let (Some(p_idx), Some(c_idx)) = (parent_idx, child_idx) {
            adjacency[p_idx].push(c_idx);
            if node_count <= CANONICAL_LINKS {
                in_degree_fixed[c_idx] = in_degree_fixed[c_idx].saturating_add(1);
            } else {
                in_degree_extra[c_idx] = in_degree_extra[c_idx].saturating_add(1);
            }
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

        if let Some(spec) = actuator_by_name.get(joint.name.as_str()) {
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

    // 3. Integridade da árvore cinemática em O(V + E) = O(34) via DFS indexado + array [u8; 34]
    let Some(&root_idx) = link_index.get(model.root_link.as_str()) else {
        violations.push(ParityViolation::CycleOrDisconnectedTree {
            format,
            detail: format!("link raiz '{}' não declarado", model.root_link),
        });
        return;
    };

    let in_degree_slice: &[u8] = if node_count <= CANONICAL_LINKS {
        &in_degree_fixed[..node_count]
    } else {
        &in_degree_extra[..node_count]
    };

    for (idx, &deg) in in_degree_slice.iter().enumerate() {
        let link_name = unique_link_names[idx];
        if idx == root_idx {
            if deg != 0 {
                violations.push(ParityViolation::CycleOrDisconnectedTree {
                    format,
                    detail: format!("link raiz '{link_name}' possui grau de entrada {deg} != 0"),
                });
            }
        } else if deg != 1 {
            violations.push(ParityViolation::CycleOrDisconnectedTree {
                format,
                detail: format!("link '{link_name}' possui grau de entrada {deg} (esperado 1)"),
            });
        }
    }

    // DFS iterativo em O(V + E) com estados de visita (0 = não visitado, 1 = em pilha, 2 = concluído)
    let mut color_fixed = [0u8; CANONICAL_LINKS];
    let mut color_extra: Vec<u8> = if node_count > CANONICAL_LINKS {
        vec![0u8; node_count]
    } else {
        Vec::new()
    };
    let color: &mut [u8] = if node_count <= CANONICAL_LINKS {
        &mut color_fixed[..node_count]
    } else {
        &mut color_extra[..node_count]
    };

    let mut stack: Vec<(usize, usize)> = Vec::with_capacity(node_count);
    color[root_idx] = 1;
    stack.push((root_idx, 0));
    let mut visited_count = 1usize;

    while let Some((node, next_edge)) = stack.pop() {
        if next_edge < adjacency[node].len() {
            let child = adjacency[node][next_edge];
            stack.push((node, next_edge + 1));
            match color[child] {
                0 => {
                    color[child] = 1;
                    visited_count += 1;
                    stack.push((child, 0));
                }
                _ => {
                    violations.push(ParityViolation::CycleOrDisconnectedTree {
                        format,
                        detail: format!(
                            "ciclo detectado envolvendo o link '{}'",
                            unique_link_names[child]
                        ),
                    });
                }
            }
        } else {
            color[node] = 2;
        }
    }

    if visited_count != node_count {
        violations.push(ParityViolation::CycleOrDisconnectedTree {
            format,
            detail: format!(
                "árvore desconexa: alcançados {} de {} links a partir de '{}'",
                visited_count, node_count, model.root_link
            ),
        });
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

// --- Analisador XML determinístico sem dependências externas ---

#[derive(Debug)]
enum XmlToken {
    Start {
        name: String,
        attrs: std::collections::BTreeMap<String, String>,
        self_closing: bool,
    },
    End {
        name: String,
    },
}

fn tokenize_xml(xml: &str, format: ModelFormat) -> Result<Vec<XmlToken>, ParityViolation> {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut idx = 0usize;
    let mut tokens = Vec::new();
    let mut open_stack: Vec<String> = Vec::new();

    while idx < len {
        let Some(rel_lt) = xml[idx..].find('<') else {
            break;
        };
        idx += rel_lt;

        if xml[idx..].starts_with("<!--") {
            let Some(end_comment) = xml[idx + 4..].find("-->") else {
                return Err(ParityViolation::ParseError {
                    format,
                    detail: "comentário XML não fechado".to_string(),
                });
            };
            idx += 4 + end_comment + 3;
            continue;
        }

        if xml[idx..].starts_with("<?") {
            let Some(end_pi) = xml[idx + 2..].find("?>") else {
                return Err(ParityViolation::ParseError {
                    format,
                    detail: "declaração XML <?...?> não fechada".to_string(),
                });
            };
            idx += 2 + end_pi + 2;
            continue;
        }

        let Some(rel_gt) = find_tag_end(&xml[idx..]) else {
            return Err(ParityViolation::ParseError {
                format,
                detail: "tag XML não fechada com '>'".to_string(),
            });
        };
        let tag_content = xml[idx + 1..idx + rel_gt].trim();
        idx += rel_gt + 1;

        if tag_content.is_empty() {
            return Err(ParityViolation::ParseError {
                format,
                detail: "tag XML vazia '<>'".to_string(),
            });
        }

        if let Some(closing_name) = tag_content.strip_prefix('/') {
            let name = closing_name.trim().to_string();
            let expected = open_stack.pop();
            if expected.as_deref() != Some(name.as_str()) {
                return Err(ParityViolation::ParseError {
                    format,
                    detail: format!(
                        "fechamento XML inválido </{name}> (esperado {:?})",
                        expected
                    ),
                });
            }
            tokens.push(XmlToken::End { name });
            continue;
        }

        let (body, self_closing) = if let Some(stripped) = tag_content.strip_suffix('/') {
            (stripped.trim_end(), true)
        } else {
            (tag_content, false)
        };

        let (name, attrs) = parse_tag_header(body, format)?;
        if !self_closing {
            open_stack.push(name.clone());
        }
        tokens.push(XmlToken::Start {
            name,
            attrs,
            self_closing,
        });
    }

    if !open_stack.is_empty() {
        return Err(ParityViolation::ParseError {
            format,
            detail: format!("tags XML não fechadas: {:?}", open_stack),
        });
    }

    Ok(tokens)
}

fn find_tag_end(slice: &str) -> Option<usize> {
    let mut in_quote: Option<u8> = None;
    for (i, &b) in slice.as_bytes().iter().enumerate() {
        match in_quote {
            Some(q) if b == q => in_quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => in_quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
    }
    None
}

fn parse_tag_header(
    body: &str,
    format: ModelFormat,
) -> Result<(String, std::collections::BTreeMap<String, String>), ParityViolation> {
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let name = body[..i].to_string();
    if name.is_empty() {
        return Err(ParityViolation::ParseError {
            format,
            detail: "nome de elemento XML vazio".to_string(),
        });
    }

    let mut attrs = std::collections::BTreeMap::new();
    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }

        let key_start = i;
        while i < len && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = body[key_start..i].to_string();
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'=' {
            return Err(ParityViolation::ParseError {
                format,
                detail: format!("atributo XML '{key}' sem '=' no elemento <{name}>"),
            });
        }
        i += 1;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || (bytes[i] != b'"' && bytes[i] != b'\'') {
            return Err(ParityViolation::ParseError {
                format,
                detail: format!("valor do atributo '{key}' sem aspas no elemento <{name}>"),
            });
        }
        let quote = bytes[i];
        i += 1;
        let val_start = i;
        while i < len && bytes[i] != quote {
            i += 1;
        }
        if i >= len {
            return Err(ParityViolation::ParseError {
                format,
                detail: format!("aspas não fechadas no atributo '{key}' de <{name}>"),
            });
        }
        let val = body[val_start..i].to_string();
        i += 1;
        attrs.insert(key, val);
    }

    Ok((name, attrs))
}

fn require_attr(
    attrs: &std::collections::BTreeMap<String, String>,
    key: &str,
    element: &str,
    format: ModelFormat,
) -> Result<String, ParityViolation> {
    attrs
        .get(key)
        .cloned()
        .ok_or_else(|| ParityViolation::ParseError {
            format,
            detail: format!("atributo obrigatório '{key}' ausente em <{element}>"),
        })
}

fn parse_f64(raw: &str, field: &str, format: ModelFormat) -> Result<f64, ParityViolation> {
    raw.trim()
        .parse::<f64>()
        .map_err(|_| ParityViolation::ParseError {
            format,
            detail: format!("número inválido '{raw}' em {field}"),
        })
}

fn parse_vec2(raw: &str, field: &str, format: ModelFormat) -> Result<[f64; 2], ParityViolation> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() != 2 {
        return Err(ParityViolation::ParseError {
            format,
            detail: format!("esperado vetor de 2 componentes em {field}, encontrado '{raw}'"),
        });
    }
    Ok([
        parse_f64(parts[0], field, format)?,
        parse_f64(parts[1], field, format)?,
    ])
}

fn parse_vec3(raw: &str, field: &str, format: ModelFormat) -> Result<[f64; 3], ParityViolation> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() != 3 {
        return Err(ParityViolation::ParseError {
            format,
            detail: format!("esperado vetor de 3 componentes em {field}, encontrado '{raw}'"),
        });
    }
    Ok([
        parse_f64(parts[0], field, format)?,
        parse_f64(parts[1], field, format)?,
        parse_f64(parts[2], field, format)?,
    ])
}

fn parse_vec6(raw: &str, field: &str, format: ModelFormat) -> Result<[f64; 6], ParityViolation> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() != 6 {
        return Err(ParityViolation::ParseError {
            format,
            detail: format!("esperado vetor de 6 componentes em {field}, encontrado '{raw}'"),
        });
    }
    Ok([
        parse_f64(parts[0], field, format)?,
        parse_f64(parts[1], field, format)?,
        parse_f64(parts[2], field, format)?,
        parse_f64(parts[3], field, format)?,
        parse_f64(parts[4], field, format)?,
        parse_f64(parts[5], field, format)?,
    ])
}

struct UrdfLinkBuilder {
    name: String,
    mass_kg: Option<f64>,
    diagonal_inertia_kg_m2: Option<[f64; 3]>,
}

impl UrdfLinkBuilder {
    fn finish(self) -> Result<LinkInertialSpec, ParityViolation> {
        let mass_kg = self
            .mass_kg
            .ok_or_else(|| ParityViolation::InvalidInertial {
                format: ModelFormat::Urdf,
                link: self.name.clone(),
                detail: "elemento <inertial>/<mass> ausente".to_string(),
            })?;
        let diagonal_inertia_kg_m2 =
            self.diagonal_inertia_kg_m2
                .ok_or_else(|| ParityViolation::InvalidInertial {
                    format: ModelFormat::Urdf,
                    link: self.name.clone(),
                    detail: "elemento <inertial>/<inertia> ausente".to_string(),
                })?;
        Ok(LinkInertialSpec {
            name: self.name,
            mass_kg,
            diagonal_inertia_kg_m2,
        })
    }
}

struct UrdfJointBuilder {
    name: String,
    parent_link: Option<String>,
    child_link: Option<String>,
    axis: Option<[f64; 3]>,
    min_position_rad: Option<f64>,
    max_position_rad: Option<f64>,
    max_velocity_rad_s: Option<f64>,
    max_torque_nm: Option<f64>,
}

impl UrdfJointBuilder {
    fn new(name: String) -> Self {
        Self {
            name,
            parent_link: None,
            child_link: None,
            axis: None,
            min_position_rad: None,
            max_position_rad: None,
            max_velocity_rad_s: None,
            max_torque_nm: None,
        }
    }

    fn finish(self) -> Result<KinematicJointSpec, ParityViolation> {
        let err = |missing: &str| ParityViolation::ParseError {
            format: ModelFormat::Urdf,
            detail: format!("junta '{}' sem <{missing}>", self.name),
        };
        Ok(KinematicJointSpec {
            name: self.name.clone(),
            parent_link: self.parent_link.ok_or_else(|| err("parent"))?,
            child_link: self.child_link.ok_or_else(|| err("child"))?,
            axis: self.axis.ok_or_else(|| err("axis"))?,
            min_position_rad: self.min_position_rad.ok_or_else(|| err("limit/@lower"))?,
            max_position_rad: self.max_position_rad.ok_or_else(|| err("limit/@upper"))?,
            max_velocity_rad_s: self
                .max_velocity_rad_s
                .ok_or_else(|| err("limit/@velocity"))?,
            max_torque_nm: self.max_torque_nm.ok_or_else(|| err("limit/@effort"))?,
        })
    }
}

struct MjcfBodyFrame {
    name: String,
    parent: Option<String>,
    mass_kg: Option<f64>,
    diagonal_inertia_kg_m2: Option<[f64; 3]>,
}

impl MjcfBodyFrame {
    fn finish(self) -> Result<LinkInertialSpec, ParityViolation> {
        let mass_kg = self
            .mass_kg
            .ok_or_else(|| ParityViolation::InvalidInertial {
                format: ModelFormat::Mjcf,
                link: self.name.clone(),
                detail: "elemento <inertial> ausente no <body>".to_string(),
            })?;
        let diagonal_inertia_kg_m2 =
            self.diagonal_inertia_kg_m2
                .ok_or_else(|| ParityViolation::InvalidInertial {
                    format: ModelFormat::Mjcf,
                    link: self.name.clone(),
                    detail: "atributo diaginertia ausente em <inertial>".to_string(),
                })?;
        Ok(LinkInertialSpec {
            name: self.name,
            mass_kg,
            diagonal_inertia_kg_m2,
        })
    }
}

struct MjcfJointBuilder {
    name: String,
    parent_link: String,
    child_link: String,
    axis: [f64; 3],
    min_position_rad: f64,
    max_position_rad: f64,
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
