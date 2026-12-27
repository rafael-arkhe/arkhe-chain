//! Exportação determinística do modelo cinemático URDF (33 DOF) e do mapa
//! canônico de atuadores em JSON a partir de [`crate::ActuatorMap::humanoid_33dof`].

use crate::actuators::{
    ActuatorGroup, ActuatorMap, JointId, DOF_COUNT, LOWER_DOF_COUNT, UPPER_DOF_COUNT,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Link raiz canônico da árvore cinemática URDF do humanóide Arkhe.
pub const ROOT_LINK_NAME: &str = "base_link";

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
            robot_name: "arkhe_humanoid_33dof".to_string(),
            include_inertial: true,
            default_damping: 0.1,
            default_friction: 0.05,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct JointKinematics {
    parent_link: &'static str,
    child_link: &'static str,
    origin_xyz: [f64; 3],
    axis_xyz: [i8; 3],
    child_mass_kg: f64,
    child_inertia_diag: [f64; 3],
}

const fn kinematics_for(id: JointId) -> JointKinematics {
    match id {
        // --- Grupo Superior (18 DOF): tronco, pescoço e braços ---
        JointId::TorsoYaw => JointKinematics {
            parent_link: "pelvis_link",
            child_link: "torso_yaw_link",
            origin_xyz: [0.0, 0.0, 0.12],
            axis_xyz: [0, 0, 1],
            child_mass_kg: 1.5,
            child_inertia_diag: [0.010, 0.010, 0.010],
        },
        JointId::TorsoPitch => JointKinematics {
            parent_link: "torso_yaw_link",
            child_link: "torso_pitch_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 1.5,
            child_inertia_diag: [0.010, 0.010, 0.010],
        },
        JointId::TorsoRoll => JointKinematics {
            parent_link: "torso_pitch_link",
            child_link: "torso_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [1, 0, 0],
            child_mass_kg: 14.0,
            child_inertia_diag: [0.220, 0.180, 0.120],
        },
        JointId::NeckYaw => JointKinematics {
            parent_link: "torso_link",
            child_link: "neck_yaw_link",
            origin_xyz: [0.0, 0.0, 0.42],
            axis_xyz: [0, 0, 1],
            child_mass_kg: 0.4,
            child_inertia_diag: [0.002, 0.002, 0.002],
        },
        JointId::NeckPitch => JointKinematics {
            parent_link: "neck_yaw_link",
            child_link: "neck_pitch_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 0.4,
            child_inertia_diag: [0.002, 0.002, 0.002],
        },
        JointId::NeckRoll => JointKinematics {
            parent_link: "neck_pitch_link",
            child_link: "head_link",
            origin_xyz: [0.0, 0.0, 0.08],
            axis_xyz: [1, 0, 0],
            child_mass_kg: 3.2,
            child_inertia_diag: [0.025, 0.025, 0.020],
        },
        JointId::LeftShoulderPitch => JointKinematics {
            parent_link: "torso_link",
            child_link: "left_shoulder_pitch_link",
            origin_xyz: [0.0, 0.20, 0.36],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 0.7,
            child_inertia_diag: [0.004, 0.004, 0.004],
        },
        JointId::LeftShoulderRoll => JointKinematics {
            parent_link: "left_shoulder_pitch_link",
            child_link: "left_shoulder_roll_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [1, 0, 0],
            child_mass_kg: 0.7,
            child_inertia_diag: [0.004, 0.004, 0.004],
        },
        JointId::LeftShoulderYaw => JointKinematics {
            parent_link: "left_shoulder_roll_link",
            child_link: "left_upper_arm_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [0, 0, 1],
            child_mass_kg: 2.1,
            child_inertia_diag: [0.018, 0.018, 0.006],
        },
        JointId::LeftElbowPitch => JointKinematics {
            parent_link: "left_upper_arm_link",
            child_link: "left_forearm_link",
            origin_xyz: [0.0, 0.0, -0.30],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 1.6,
            child_inertia_diag: [0.012, 0.012, 0.004],
        },
        JointId::LeftWristYaw => JointKinematics {
            parent_link: "left_forearm_link",
            child_link: "left_wrist_yaw_link",
            origin_xyz: [0.0, 0.0, -0.26],
            axis_xyz: [0, 0, 1],
            child_mass_kg: 0.35,
            child_inertia_diag: [0.001, 0.001, 0.001],
        },
        JointId::LeftWristPitch => JointKinematics {
            parent_link: "left_wrist_yaw_link",
            child_link: "left_hand_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 0.65,
            child_inertia_diag: [0.003, 0.003, 0.002],
        },
        JointId::RightShoulderPitch => JointKinematics {
            parent_link: "torso_link",
            child_link: "right_shoulder_pitch_link",
            origin_xyz: [0.0, -0.20, 0.36],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 0.7,
            child_inertia_diag: [0.004, 0.004, 0.004],
        },
        JointId::RightShoulderRoll => JointKinematics {
            parent_link: "right_shoulder_pitch_link",
            child_link: "right_shoulder_roll_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [1, 0, 0],
            child_mass_kg: 0.7,
            child_inertia_diag: [0.004, 0.004, 0.004],
        },
        JointId::RightShoulderYaw => JointKinematics {
            parent_link: "right_shoulder_roll_link",
            child_link: "right_upper_arm_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [0, 0, 1],
            child_mass_kg: 2.1,
            child_inertia_diag: [0.018, 0.018, 0.006],
        },
        JointId::RightElbowPitch => JointKinematics {
            parent_link: "right_upper_arm_link",
            child_link: "right_forearm_link",
            origin_xyz: [0.0, 0.0, -0.30],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 1.6,
            child_inertia_diag: [0.012, 0.012, 0.004],
        },
        JointId::RightWristYaw => JointKinematics {
            parent_link: "right_forearm_link",
            child_link: "right_wrist_yaw_link",
            origin_xyz: [0.0, 0.0, -0.26],
            axis_xyz: [0, 0, 1],
            child_mass_kg: 0.35,
            child_inertia_diag: [0.001, 0.001, 0.001],
        },
        JointId::RightWristPitch => JointKinematics {
            parent_link: "right_wrist_yaw_link",
            child_link: "right_hand_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 0.65,
            child_inertia_diag: [0.003, 0.003, 0.002],
        },
        // --- Grupo Inferior (15 DOF): pelve e pernas ---
        JointId::PelvisYaw => JointKinematics {
            parent_link: ROOT_LINK_NAME,
            child_link: "pelvis_yaw_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [0, 0, 1],
            child_mass_kg: 1.2,
            child_inertia_diag: [0.008, 0.008, 0.008],
        },
        JointId::PelvisPitch => JointKinematics {
            parent_link: "pelvis_yaw_link",
            child_link: "pelvis_pitch_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 1.2,
            child_inertia_diag: [0.008, 0.008, 0.008],
        },
        JointId::PelvisRoll => JointKinematics {
            parent_link: "pelvis_pitch_link",
            child_link: "pelvis_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [1, 0, 0],
            child_mass_kg: 6.5,
            child_inertia_diag: [0.075, 0.065, 0.080],
        },
        JointId::LeftHipYaw => JointKinematics {
            parent_link: "pelvis_link",
            child_link: "left_hip_yaw_link",
            origin_xyz: [0.0, 0.10, -0.06],
            axis_xyz: [0, 0, 1],
            child_mass_kg: 1.1,
            child_inertia_diag: [0.007, 0.007, 0.007],
        },
        JointId::LeftHipRoll => JointKinematics {
            parent_link: "left_hip_yaw_link",
            child_link: "left_hip_roll_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [1, 0, 0],
            child_mass_kg: 1.1,
            child_inertia_diag: [0.007, 0.007, 0.007],
        },
        JointId::LeftHipPitch => JointKinematics {
            parent_link: "left_hip_roll_link",
            child_link: "left_thigh_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 6.2,
            child_inertia_diag: [0.095, 0.095, 0.020],
        },
        JointId::LeftKneePitch => JointKinematics {
            parent_link: "left_thigh_link",
            child_link: "left_shin_link",
            origin_xyz: [0.0, 0.0, -0.40],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 3.8,
            child_inertia_diag: [0.055, 0.055, 0.010],
        },
        JointId::LeftAnklePitch => JointKinematics {
            parent_link: "left_shin_link",
            child_link: "left_ankle_pitch_link",
            origin_xyz: [0.0, 0.0, -0.38],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 0.45,
            child_inertia_diag: [0.002, 0.002, 0.002],
        },
        JointId::LeftAnkleRoll => JointKinematics {
            parent_link: "left_ankle_pitch_link",
            child_link: "left_foot_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [1, 0, 0],
            child_mass_kg: 1.25,
            child_inertia_diag: [0.004, 0.012, 0.014],
        },
        JointId::RightHipYaw => JointKinematics {
            parent_link: "pelvis_link",
            child_link: "right_hip_yaw_link",
            origin_xyz: [0.0, -0.10, -0.06],
            axis_xyz: [0, 0, 1],
            child_mass_kg: 1.1,
            child_inertia_diag: [0.007, 0.007, 0.007],
        },
        JointId::RightHipRoll => JointKinematics {
            parent_link: "right_hip_yaw_link",
            child_link: "right_hip_roll_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [1, 0, 0],
            child_mass_kg: 1.1,
            child_inertia_diag: [0.007, 0.007, 0.007],
        },
        JointId::RightHipPitch => JointKinematics {
            parent_link: "right_hip_roll_link",
            child_link: "right_thigh_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 6.2,
            child_inertia_diag: [0.095, 0.095, 0.020],
        },
        JointId::RightKneePitch => JointKinematics {
            parent_link: "right_thigh_link",
            child_link: "right_shin_link",
            origin_xyz: [0.0, 0.0, -0.40],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 3.8,
            child_inertia_diag: [0.055, 0.055, 0.010],
        },
        JointId::RightAnklePitch => JointKinematics {
            parent_link: "right_shin_link",
            child_link: "right_ankle_pitch_link",
            origin_xyz: [0.0, 0.0, -0.38],
            axis_xyz: [0, 1, 0],
            child_mass_kg: 0.45,
            child_inertia_diag: [0.002, 0.002, 0.002],
        },
        JointId::RightAnkleRoll => JointKinematics {
            parent_link: "right_ankle_pitch_link",
            child_link: "right_foot_link",
            origin_xyz: [0.0, 0.0, 0.0],
            axis_xyz: [1, 0, 0],
            child_mass_kg: 1.25,
            child_inertia_diag: [0.004, 0.012, 0.014],
        },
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

fn write_link(
    out: &mut String,
    name: &str,
    include_inertial: bool,
    mass_kg: f64,
    inertia_diag: [f64; 3],
) {
    if !include_inertial {
        let _ = writeln!(out, "  <link name=\"{name}\"/>");
        return;
    }
    let _ = writeln!(out, "  <link name=\"{name}\">");
    let _ = writeln!(out, "    <inertial>");
    let _ = writeln!(
        out,
        "      <origin xyz=\"0.000000 0.000000 0.000000\" rpy=\"0.000000 0.000000 0.000000\"/>"
    );
    let _ = writeln!(out, "      <mass value=\"{mass_kg:.6}\"/>");
    let _ = writeln!(
        out,
        "      <inertia ixx=\"{:.6}\" ixy=\"0.000000\" ixz=\"0.000000\" iyy=\"{:.6}\" iyz=\"0.000000\" izz=\"{:.6}\"/>",
        inertia_diag[0], inertia_diag[1], inertia_diag[2]
    );
    let _ = writeln!(out, "    </inertial>");
    let _ = writeln!(out, "  </link>");
}

const fn group_label(group: ActuatorGroup) -> &'static str {
    match group {
        ActuatorGroup::UpperBody => "upper_body",
        ActuatorGroup::LowerBody => "lower_body",
    }
}

/// Exporta de forma determinística o modelo URDF 1.0 completo (33 juntas `revolute`
/// e 34 links) diretamente a partir de [`crate::ActuatorMap::humanoid_33dof`].
pub fn export_humanoid_33dof_urdf(config: &KinematicExportConfig) -> String {
    let map = ActuatorMap::humanoid_33dof();
    let robot_name = if config.robot_name.trim().is_empty() {
        "arkhe_humanoid_33dof".to_string()
    } else {
        escape_xml_attr(config.robot_name.trim())
    };
    let damping = sanitize_non_negative(config.default_damping);
    let friction = sanitize_non_negative(config.default_friction);

    let mut out = String::with_capacity(16 * 1024);
    let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = writeln!(
        out,
        "<!-- Gerado deterministicamente por arkhe_ethercat_types::export_humanoid_33dof_urdf() a partir de ActuatorMap::humanoid_33dof() ({DOF_COUNT} DOF: {UPPER_DOF_COUNT} superiores + {LOWER_DOF_COUNT} inferiores). Não edite manualmente. -->"
    );
    let _ = writeln!(out, "<robot name=\"{robot_name}\">");

    // Link raiz canônico (`base_link`).
    write_link(
        &mut out,
        ROOT_LINK_NAME,
        config.include_inertial,
        1.0,
        [0.010, 0.010, 0.010],
    );

    // Demais 33 links filhos em ordem canônica (`JointId::ALL`).
    for spec in map.specs() {
        let kin = kinematics_for(spec.id);
        write_link(
            &mut out,
            kin.child_link,
            config.include_inertial,
            kin.child_mass_kg,
            kin.child_inertia_diag,
        );
    }

    // 33 juntas `revolute` em ordem canônica (`station_alias` 1..=33).
    for spec in map.specs() {
        let kin = kinematics_for(spec.id);
        let joint_name = spec.id.name();
        let group = group_label(spec.group);
        let _ = writeln!(
            out,
            "  <!-- index={} station_alias={} group={} max_temperature_c={:.6} -->",
            spec.id.index(),
            spec.station_alias,
            group,
            spec.limits.max_temperature_c
        );
        let _ = writeln!(out, "  <joint name=\"{joint_name}\" type=\"revolute\">");
        let _ = writeln!(out, "    <parent link=\"{}\"/>", kin.parent_link);
        let _ = writeln!(out, "    <child link=\"{}\"/>", kin.child_link);
        let _ = writeln!(
            out,
            "    <origin xyz=\"{:.6} {:.6} {:.6}\" rpy=\"0.000000 0.000000 0.000000\"/>",
            kin.origin_xyz[0], kin.origin_xyz[1], kin.origin_xyz[2]
        );
        let _ = writeln!(
            out,
            "    <axis xyz=\"{} {} {}\"/>",
            kin.axis_xyz[0], kin.axis_xyz[1], kin.axis_xyz[2]
        );
        let _ = writeln!(
            out,
            "    <limit lower=\"{:.6}\" upper=\"{:.6}\" effort=\"{:.6}\" velocity=\"{:.6}\"/>",
            spec.limits.min_position_rad,
            spec.limits.max_position_rad,
            spec.limits.max_torque_nm,
            spec.limits.max_velocity_rad_s
        );
        let _ = writeln!(
            out,
            "    <dynamics damping=\"{damping:.6}\" friction=\"{friction:.6}\"/>"
        );
        let _ = writeln!(out, "  </joint>");
    }

    let _ = writeln!(out, "</robot>");
    out
}

/// Exporta o mapa canônico [`crate::ActuatorMap::humanoid_33dof`] em formato JSON
/// determinístico para validação cruzada externa (ex.: `scripts/verify_urdf_parity.py`).
pub fn export_humanoid_33dof_actuator_map_json() -> String {
    let map = ActuatorMap::humanoid_33dof();
    let mut out = String::with_capacity(8 * 1024);
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema_version\": \"arkhe-actuator-map/v1\",");
    let _ = writeln!(out, "  \"root_link\": \"{ROOT_LINK_NAME}\",");
    let _ = writeln!(out, "  \"dof_count\": {DOF_COUNT},");
    let _ = writeln!(out, "  \"upper_dof_count\": {UPPER_DOF_COUNT},");
    let _ = writeln!(out, "  \"lower_dof_count\": {LOWER_DOF_COUNT},");
    let _ = writeln!(out, "  \"joints\": [");
    for (idx, spec) in map.specs().iter().enumerate() {
        let kin = kinematics_for(spec.id);
        let comma = if idx + 1 < DOF_COUNT { "," } else { "" };
        let _ = writeln!(out, "    {{");
        let _ = writeln!(out, "      \"index\": {},", spec.id.index());
        let _ = writeln!(out, "      \"name\": \"{}\",", spec.id.name());
        let _ = writeln!(out, "      \"station_alias\": {},", spec.station_alias);
        let _ = writeln!(out, "      \"group\": \"{}\",", group_label(spec.group));
        let _ = writeln!(out, "      \"parent_link\": \"{}\",", kin.parent_link);
        let _ = writeln!(out, "      \"child_link\": \"{}\",", kin.child_link);
        let _ = writeln!(
            out,
            "      \"axis\": [{}, {}, {}],",
            kin.axis_xyz[0], kin.axis_xyz[1], kin.axis_xyz[2]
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
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn urdf_export_is_deterministic_and_contains_all_33_joints() {
        let cfg = KinematicExportConfig::default();
        let first = export_humanoid_33dof_urdf(&cfg);
        let second = export_humanoid_33dof_urdf(&cfg);
        assert_eq!(first, second);

        let map = ActuatorMap::humanoid_33dof();
        for spec in map.specs() {
            let needle = format!("<joint name=\"{}\" type=\"revolute\">", spec.id.name());
            assert!(
                first.contains(&needle),
                "junta canônica ausente no URDF: {}",
                spec.id.name()
            );
        }
        assert_eq!(first.matches("<joint ").count(), DOF_COUNT);
        assert_eq!(first.matches("<link ").count(), DOF_COUNT + 1);
    }

    #[test]
    fn kinematic_tree_has_unique_links_and_single_root() {
        let mut links = HashSet::new();
        assert!(links.insert(ROOT_LINK_NAME));
        for id in JointId::ALL {
            let kin = kinematics_for(id);
            assert!(
                links.insert(kin.child_link),
                "link filho duplicado na árvore cinemática: {}",
                kin.child_link
            );
        }
        for id in JointId::ALL {
            let kin = kinematics_for(id);
            assert!(
                links.contains(kin.parent_link),
                "link pai inexistente para junta {}: {}",
                id.name(),
                kin.parent_link
            );
        }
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
        assert!(urdf.contains("<robot name=\"arkhe&lt;&quot;humanoid&amp;33&apos;&gt;\">"));
        assert!(urdf.contains("<dynamics damping=\"0.000000\" friction=\"0.000000\"/>"));
        assert!(!urdf.contains("<inertial>"));
    }

    #[test]
    fn actuator_map_json_contains_all_33_canonical_joints() {
        let json = export_humanoid_33dof_actuator_map_json();
        assert!(json.contains("\"dof_count\": 33"));
        assert!(json.contains("\"upper_dof_count\": 18"));
        assert!(json.contains("\"lower_dof_count\": 15"));
        for id in JointId::ALL {
            assert!(json.contains(&format!("\"name\": \"{}\"", id.name())));
        }
    }
}
