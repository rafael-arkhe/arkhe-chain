//! Testes consumidores e negativos fail-closed do modelo cinemático e dinâmico
//! canônico 33-DOF (URDF e MJCF derivado) contra `arkhe-ethercat-types`,
//! `arkhe-safety-mcu` e `docs/humanoid/spec.lock.json`.

use arkhe_ethercat_types::{
    ActuatorMap, CollisionGeometry, HumanoidModelValidator, JointId, KinematicModel33Dof,
    ModelValidationError, DOF_COUNT, LOWER_DOF_COUNT, UPPER_DOF_COUNT,
};
use arkhe_safety_mcu::{
    BrakeState, DualChannelTorqueSample, HardwareEStopState, SafetyLayer, SafetyLayerDecision,
    SafetyLayerViolation, SafetyLimits,
};
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("integrations/")
        .parent()
        .expect("raiz do repositório")
        .to_path_buf()
}

#[test]
fn canonical_urdf_and_mjcf_match_ethercat_map_and_safety_mcu_limits() {
    let map = ActuatorMap::humanoid_33dof();
    let mcu_limits = KinematicModel33Dof::safety_limits_from_actuator_map(&map);
    let canonical = KinematicModel33Dof::canonical();

    // 1. Verificar o ativo URDF canônico materializado em docs/humanoid/models/humanoid_33dof.urdf
    // e garantir que o arquivo legado redundante docs/humanoid/humanoid-33dof.urdf não existe.
    let legacy_urdf_path = repo_root().join("docs/humanoid/humanoid-33dof.urdf");
    assert!(
        !legacy_urdf_path.exists(),
        "arquivo legado redundante não deve existir: {}",
        legacy_urdf_path.display()
    );
    let urdf_path = repo_root().join("docs/humanoid/models/humanoid_33dof.urdf");
    let urdf_on_disk = std::fs::read_to_string(&urdf_path)
        .unwrap_or_else(|e| panic!("FAIL_CLOSED: falha ao ler {}: {e}", urdf_path.display()));
    assert_eq!(
        urdf_on_disk,
        canonical.to_urdf_xml(),
        "docs/humanoid/models/humanoid_33dof.urdf divergiu da serialização canônica determinística"
    );

    let parsed_urdf =
        KinematicModel33Dof::parse_and_validate_urdf(&urdf_on_disk, &map, &mcu_limits)
            .expect("URDF canônico 33-DOF deve passar validação fail-closed");
    assert_eq!(parsed_urdf.joints.len(), DOF_COUNT);
    assert_eq!(parsed_urdf.links.len(), DOF_COUNT + 1);
    assert_eq!(
        parsed_urdf
            .joints
            .iter()
            .filter(|j| j.id.index() < UPPER_DOF_COUNT)
            .count(),
        UPPER_DOF_COUNT
    );
    assert_eq!(
        parsed_urdf
            .joints
            .iter()
            .filter(|j| j.id.index() >= UPPER_DOF_COUNT)
            .count(),
        LOWER_DOF_COUNT
    );

    // 2. Verificar derivação MJCF determinística e paridade ponta a ponta com o arquivo versionado.
    let mjcf_xml = parsed_urdf.to_mjcf_xml();
    assert_eq!(mjcf_xml, canonical.to_mjcf_xml());
    let mjcf_path = repo_root().join(arkhe_ethercat_types::CANONICAL_MJCF_REL_PATH);
    let mjcf_on_disk = std::fs::read_to_string(&mjcf_path)
        .unwrap_or_else(|e| panic!("FAIL_CLOSED: falha ao ler {}: {e}", mjcf_path.display()));
    assert_eq!(
        mjcf_on_disk, mjcf_xml,
        "docs/humanoid/models/humanoid_33dof.mjcf divergiu da serialização canônica determinística"
    );
    let parsed_mjcf =
        KinematicModel33Dof::parse_and_validate_mjcf(&mjcf_on_disk, &map, &mcu_limits)
            .expect("MJCF derivado 33-DOF deve passar validação fail-closed");
    assert_eq!(parsed_mjcf.joints.len(), DOF_COUNT);

    let (urdf_spec, mjcf_spec) =
        arkhe_ethercat_types::validate_urdf_mjcf_parity(&urdf_on_disk, &mjcf_on_disk, &map)
            .expect("docs/humanoid/models/humanoid_33dof.urdf e docs/humanoid/models/humanoid_33dof.mjcf devem manter paridade estrita de massas, inércias e limites");
    assert_eq!(urdf_spec.links.len(), DOF_COUNT + 1);
    assert_eq!(mjcf_spec.links.len(), DOF_COUNT + 1);

    // 3. Verificar vínculo com docs/humanoid/spec.lock.json.
    let spec_lock_path = repo_root().join("docs/humanoid/spec.lock.json");
    let spec_lock_raw = std::fs::read_to_string(&spec_lock_path).unwrap_or_else(|e| {
        panic!(
            "FAIL_CLOSED: falha ao ler {}: {e}",
            spec_lock_path.display()
        )
    });
    assert!(
        spec_lock_raw.contains("docs/humanoid/models/humanoid_33dof.urdf"),
        "spec.lock.json deve referenciar docs/humanoid/models/humanoid_33dof.urdf"
    );
    assert!(
        !spec_lock_raw.contains("docs/humanoid/humanoid-33dof.urdf"),
        "spec.lock.json não deve referenciar o caminho legado docs/humanoid/humanoid-33dof.urdf"
    );

    // 4. Consumidor real do firmware arkhe-safety-mcu: limites derivados do URDF 33-DOF.
    let derived_mcu_limits = parsed_urdf
        .to_safety_limits()
        .expect("conversão para SafetyLimits do MCU");
    assert_eq!(derived_mcu_limits, mcu_limits);

    let layer = SafetyLayer::with_default_thresholds(derived_mcu_limits);
    let now_us = 20_000;
    let nominal_samples = core::array::from_fn(|i| {
        let safe_torque = (derived_mcu_limits[i].max_torque_nm() * 0.5).min(15.0);
        let adc_counts = (safe_torque * 100.0) as i32;
        DualChannelTorqueSample::new_qdd(
            i as u8,
            safe_torque,
            adc_counts,
            safe_torque,
            adc_counts,
            now_us - 100,
        )
    });
    let admit = layer
        .verify_dual_channel(
            BrakeState::Released,
            HardwareEStopState::Released,
            &nominal_samples,
            now_us,
        )
        .expect("amostras dentro dos limites do modelo 33-DOF devem receber ADMIT");
    assert_eq!(admit.decision, SafetyLayerDecision::Admit);

    // Exceder o limite de torque da junta neck_pitch (18.0 N·m) deve disparar rejeição fail-closed no MCU.
    let mut excess_samples = nominal_samples;
    let neck_idx = JointId::NeckPitch.index();
    let over_torque = derived_mcu_limits[neck_idx].max_torque_nm() + 1.0;
    let over_counts = (over_torque * 100.0) as i32;
    excess_samples[neck_idx] = DualChannelTorqueSample::new_qdd(
        neck_idx as u8,
        over_torque,
        over_counts,
        over_torque,
        over_counts,
        now_us - 100,
    );
    assert!(matches!(
        layer.verify_dual_channel(
            BrakeState::Released,
            HardwareEStopState::Released,
            &excess_samples,
            now_us
        ),
        Err(SafetyLayerViolation::TorqueLimitExceeded { joint_index: 4, .. })
    ));
}

#[test]
fn rejects_dof_count_not_equal_to_33() {
    let map = ActuatorMap::humanoid_33dof();
    let mcu_limits = KinematicModel33Dof::safety_limits_from_actuator_map(&map);

    let mut under = KinematicModel33Dof::canonical();
    under.joints.pop();
    assert!(matches!(
        under.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::DofCountMismatch {
            expected: 33,
            actual: 32
        })
    ));

    let mut over = KinematicModel33Dof::canonical();
    let extra = over.joints[0].clone();
    over.joints.push(extra);
    assert!(matches!(
        over.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::DofCountMismatch {
            expected: 33,
            actual: 34
        })
    ));
}

#[test]
fn rejects_divergent_joint_name_or_index_order() {
    let map = ActuatorMap::humanoid_33dof();
    let mcu_limits = KinematicModel33Dof::safety_limits_from_actuator_map(&map);

    let mut renamed = KinematicModel33Dof::canonical();
    renamed.joints[6].name = "left_shoulder_pitch_tampered".to_string();
    assert!(matches!(
        renamed.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::JointNameMismatch { index: 6, .. })
    ));

    let mut swapped = KinematicModel33Dof::canonical();
    swapped.joints.swap(0, 1);
    assert!(matches!(
        swapped.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::JointIndexMismatch { expected: 0, .. })
    ));
}

#[test]
fn rejects_out_of_range_or_mismatched_limits_against_ethercat_and_mcu() {
    let map = ActuatorMap::humanoid_33dof();
    let mcu_limits = KinematicModel33Dof::safety_limits_from_actuator_map(&map);

    // 1. Limite de torque adulterado em URDF deve falhar fechado.
    let mut bad_torque = KinematicModel33Dof::canonical();
    bad_torque.joints[JointId::LeftKneePitch.index()]
        .limits
        .max_torque_nm = 250.0;
    assert!(matches!(
        bad_torque.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::LimitParityMismatch {
            field: "ethercat.max_torque_nm",
            ..
        })
    ));

    // 2. Limite de velocidade zero ou negativo deve falhar fechado.
    let mut bad_vel = KinematicModel33Dof::canonical();
    bad_vel.joints[0].limits.max_velocity_rad_s = 0.0;
    assert!(matches!(
        bad_vel.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::InvalidVelocityLimit { .. })
    ));

    // 3. Faixa de posição invertida deve falhar fechado.
    let mut bad_pos = KinematicModel33Dof::canonical();
    bad_pos.joints[0].limits.min_position_rad = 1.0;
    bad_pos.joints[0].limits.max_position_rad = -1.0;
    assert!(matches!(
        bad_pos.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::InvalidPositionRange { .. })
    ));

    // 4. Divergência contra SafetyLimits do MCU deve falhar fechado.
    let canonical = KinematicModel33Dof::canonical();
    let mut drifted_mcu = mcu_limits;
    drifted_mcu[JointId::RightAnklePitch.index()] = SafetyLimits::new(95.0, 8.0, -0.85, 0.85);
    assert!(matches!(
        canonical.validate_parity(&map, &drifted_mcu),
        Err(ModelValidationError::LimitParityMismatch {
            field: "mcu.max_torque_nm",
            ..
        })
    ));
}

#[test]
fn rejects_invalid_mass_inertia_and_collision_envelopes() {
    let map = ActuatorMap::humanoid_33dof();
    let mcu_limits = KinematicModel33Dof::safety_limits_from_actuator_map(&map);

    // Massa <= 0
    let mut zero_mass = KinematicModel33Dof::canonical();
    zero_mass.links[1].inertial.mass_kg = 0.0;
    assert!(matches!(
        zero_mass.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::InvalidMass { .. })
    ));

    // Massa NaN
    let mut nan_mass = KinematicModel33Dof::canonical();
    nan_mass.links[1].inertial.mass_kg = f64::NAN;
    assert!(matches!(
        nan_mass.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::NonFiniteParameter { .. })
    ));

    // Inércia Inf
    let mut inf_inertia = KinematicModel33Dof::canonical();
    inf_inertia.links[2].inertial.inertia.ixx = f64::INFINITY;
    assert!(matches!(
        inf_inertia.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::NonFiniteParameter { .. })
    ));

    // Inércia com diagonal <= 0
    let mut neg_inertia = KinematicModel33Dof::canonical();
    neg_inertia.links[2].inertial.inertia.izz = -0.01;
    assert!(matches!(
        neg_inertia.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::InvalidInertia { .. })
    ));

    // Violação da desigualdade triangular
    let mut bad_tri = KinematicModel33Dof::canonical();
    bad_tri.links[2].inertial.inertia.ixx = 0.01;
    bad_tri.links[2].inertial.inertia.iyy = 0.01;
    bad_tri.links[2].inertial.inertia.izz = 1.0;
    assert!(matches!(
        bad_tri.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::InvalidInertia { .. })
    ));

    // Envoltório de colisão com dimensão <= 0
    let mut bad_col = KinematicModel33Dof::canonical();
    bad_col.links[0].collision.geometry = CollisionGeometry::Box {
        size_xyz: [0.2, 0.0, 0.1],
    };
    assert!(matches!(
        bad_col.validate_parity(&map, &mcu_limits),
        Err(ModelValidationError::InvalidCollisionEnvelope { .. })
    ));

    // URDF com NaN em atributo XML deve ser rejeitado fail-closed.
    let bad_urdf = KinematicModel33Dof::canonical()
        .to_urdf_xml()
        .replace("mass value=\"4.000000\"", "mass value=\"NaN\"");
    assert!(matches!(
        KinematicModel33Dof::parse_and_validate_urdf(&bad_urdf, &map, &mcu_limits),
        Err(ModelValidationError::NonFiniteParameter { .. })
    ));
}

#[test]
fn rejects_tampered_mjcf_torque_or_missing_actuator() {
    let map = ActuatorMap::humanoid_33dof();
    let mcu_limits = KinematicModel33Dof::safety_limits_from_actuator_map(&map);
    let mjcf = KinematicModel33Dof::canonical().to_mjcf_xml();

    let tampered_torque = mjcf.replace(
        "name=\"neck_yaw\" joint=\"neck_yaw\" ctrllimited=\"true\" ctrlrange=\"-18.000000 18.000000\" forcelimited=\"true\" forcerange=\"-18.000000 18.000000\"",
        "name=\"neck_yaw\" joint=\"neck_yaw\" ctrllimited=\"true\" ctrlrange=\"-40.000000 40.000000\" forcelimited=\"true\" forcerange=\"-40.000000 40.000000\"",
    );
    assert_ne!(tampered_torque, mjcf);
    assert!(matches!(
        KinematicModel33Dof::parse_and_validate_mjcf(&tampered_torque, &map, &mcu_limits),
        Err(ModelValidationError::LimitParityMismatch {
            field: "ethercat.max_torque_nm",
            ..
        })
    ));

    let missing_motor = mjcf
        .lines()
        .filter(|line| !line.contains("<motor name=\"right_ankle_roll\""))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(matches!(
        KinematicModel33Dof::parse_and_validate_mjcf(&missing_motor, &map, &mcu_limits),
        Err(ModelValidationError::MalformedDocument { .. })
    ));
}
