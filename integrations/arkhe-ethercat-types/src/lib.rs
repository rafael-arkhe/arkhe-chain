//! Contratos leves EtherCAT CiA 402 (33 DOF: 18 superiores + 15 inferiores),
//! preempção FSoE via `arkhe-barrier`, caixa postal sem bloqueio e protocolo IPC,
//! desacoplados do transporte físico `ethercrab` e sem dependência de `tokio`.

pub mod actuators;
pub mod barrier;
pub mod cia402;
pub mod ipc;
pub mod kinematic_parity;
pub mod kinematics;
pub mod ring;
pub mod sdo;
pub mod sim_to_real;
pub mod telemetry;

pub use actuators::{
    ActuatorGroup, ActuatorMap, JointCommand, JointFeedback, JointId, JointLimits, JointSpec,
    SafetyViolation, DOF_COUNT, LOWER_DOF_COUNT, UPPER_DOF_COUNT,
};
#[cfg(any(test, feature = "sim-test-only"))]
pub use barrier::SimulatedFsoePlcBridge;
pub use barrier::{
    BarrierError, BarrierSupervisor, EtherCatPreemptionDriver, EtherCatPreemptionTransport,
    FailClosedDisconnectedTransport, FailClosedFsoePlcBridge, ReconciliationRecord,
    RedundantRingPreemptionTransport, SafeStopMode, WatchdogEscalationStage,
    RECONCILIATION_RING_CAPACITY,
};
pub use cia402::{Cia402State, OperationMode, RxPdo, TxPdo, RX_PDO_BYTES, TX_PDO_BYTES};
pub use ipc::{
    decode_ethercat_ipc_json, AuthorizationRequest, AuthorizedStepRequest, IpcRequest, IpcResponse,
    PreemptionSummary, DEFAULT_SOCKET_PATH, IPC_ERR_FAULT_INJECTION_DISABLED, MAX_IPC_FRAME_BYTES,
};
pub use kinematic_parity::{
    validate_canonical_humanoid_33dof_models, validate_urdf_mjcf_parity,
    DeterministicKinematicParityValidator, KinematicJointSpec, KinematicModelSpec,
    KinematicParityValidator, LinkInertialSpec, ModelFormat, ParityViolation,
    CANONICAL_HUMANOID_33DOF_MJCF, CANONICAL_HUMANOID_33DOF_URDF, CANONICAL_MJCF_REL_PATH,
    CANONICAL_URDF_REL_PATH,
};
pub use kinematics::{
    export_humanoid_33dof_actuator_map_json, export_humanoid_33dof_mjcf,
    export_humanoid_33dof_urdf, validate_kinematic_tree_acyclicity, CollisionEnvelope,
    CollisionGeometry, HumanoidModelValidator, InertiaTensor, InertialSpec, JointKinematicSpec,
    KinematicExportConfig, KinematicJointType, KinematicModel33Dof, KinematicParityInvariants,
    LinkSpec, ModelValidationError, ParsedJointSpec, ParsedKinematicModel33Dof, ParsedLinkSpec,
    CANONICAL_LINK_COUNT, CANONICAL_MODEL_NAME, CANONICAL_ROOT_LINK, LIMIT_PARITY_EPSILON,
};
pub use ring::{
    reconcile_domain_ring_cycle, reconcile_dual_group_ring_cycle, reconcile_group_ring_cycle,
    reconcile_ring_cycle, DualRingCycleReport, DualRingTransport, GroupRingCycleReport, PortId,
    RedundantRingTransport, RingCycleReport, RingDomain, RingFaultEvent, RingHealth,
    StationAliasTable, TransportMode, DEFAULT_PDU_TIMEOUT_US, EXPECTED_LOWER_WKC,
    EXPECTED_RING_WKC, EXPECTED_UPPER_WKC, LOWER_RING_WKC, MAX_DOMAIN_DOFS, UPPER_RING_WKC,
    WKC_PER_SLAVE,
};
pub use sdo::{
    coe_index, SdoAddress, SdoChannel, SdoError, SdoOperation, SdoRequest, SdoResponse, SdoValue,
};
pub use sim_to_real::{
    ContainmentGateHook, ContainmentVetoVerdict, DeterministicSimClock, DomainPerturbationProfile,
    DomainRandomizationConfig, GroundContactState, IntegratorKind, JointPhysicsState33Dof,
    PassThroughContainmentGate, PhysicsEngineKind, SceneDescriptor, SimBackendError, SimClock,
    SimClockMode, SimContractError, SimFaultReason, SimJointState, SimPhysicsBackend, SimStepInput,
    SimStepOutput, SimStepTelemetry, SimToRealVerdict, SystemMonotonicClock, CONTROL_BUDGET_P99_NS,
    DEFAULT_MJCF_MODEL_PATH, DEFAULT_MUJOCO_RUNNER_SCRIPT, MAX_BUS_DELAY_CYCLES,
    MAX_GROUND_FRICTION, MAX_MASS_SCALE, MIN_GROUND_FRICTION, MIN_MASS_SCALE, NOMINAL_GRAVITY_MPS2,
    NOMINAL_PELVIS_HEIGHT_M, NOMINAL_SIM_DT_S, SIM_CONTROL_BUDGET_US,
};
pub use telemetry::{
    encode_transport_kind, BusTelemetrySnapshot, DeterministicMcapReader, DeterministicMcapWriter,
    McapChannelSchema, McapReadPolicy, McapReplayError, McapReplaySummary, NonBlockingBusMailbox,
    ReadOnlyRos2Bridge, RoboticsTelemetryFrame, Ros2BridgeDirection, Ros2BridgeError,
    Ros2BridgeMetrics, Ros2PublishedMessage, Ros2ReadOnlySink, RtTelemetryState, TelemetrySeqlock,
    DEFAULT_FOXGLOVE_SCHEMA_NAME, DEFAULT_FOXGLOVE_TELEMETRY_TOPIC, EVIDENCE_RING_CAPACITY,
    MAX_JITTER_BUDGET_NS, MAX_MCAP_FILE_BYTES, MAX_TRANSPORT_KIND_BYTES, MCAP_MAGIC,
    MCAP_MESSAGE_ENCODING_JSON, MCAP_PROFILE_ROBOTICS, MCAP_SCHEMA_ENCODING_JSONSCHEMA,
    NOMINAL_CYCLE_PERIOD_US, SCHEMA_ARKHE_SAFETY_STATE, SCHEMA_FOXGLOVE_IMU,
    SCHEMA_FOXGLOVE_JOINT_STATES, TOPIC_IMU, TOPIC_JOINT_STATES, TOPIC_SAFETY_STATE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_safety_core::CANONICAL_JOINT_ACTUATOR_IDS;
    use std::path::{Path, PathBuf};

    #[test]
    fn urdf_mjcf_parity_matches_humanoid_33dof_actuator_map() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("raiz do repositório deve ser resolvível");
        let urdf_path = repo_root.join(CANONICAL_URDF_REL_PATH);
        let mjcf_path = repo_root.join(CANONICAL_MJCF_REL_PATH);

        let urdf_disk = std::fs::read_to_string(&urdf_path)
            .unwrap_or_else(|e| panic!("falha ao ler {}: {e}", urdf_path.display()));
        let mjcf_disk = std::fs::read_to_string(&mjcf_path)
            .unwrap_or_else(|e| panic!("falha ao ler {}: {e}", mjcf_path.display()));

        assert_eq!(urdf_disk, CANONICAL_HUMANOID_33DOF_URDF);
        assert_eq!(mjcf_disk, CANONICAL_HUMANOID_33DOF_MJCF);

        let actuator_map = ActuatorMap::humanoid_33dof();
        let (urdf_spec, mjcf_spec) =
            validate_urdf_mjcf_parity(&urdf_disk, &mjcf_disk, &actuator_map)
                .expect("URDF e MJCF versionados devem satisfazer paridade estrita de 33 DOF");

        assert_eq!(urdf_spec.joints.len(), CANONICAL_JOINT_ACTUATOR_IDS.len());
        assert_eq!(mjcf_spec.joints.len(), CANONICAL_JOINT_ACTUATOR_IDS.len());
        assert_eq!(urdf_spec.root_link, mjcf_spec.root_link);

        for &joint_name in &CANONICAL_JOINT_ACTUATOR_IDS {
            assert!(
                urdf_spec.joints.iter().any(|j| j.name == joint_name),
                "junta canônica '{joint_name}' ausente no URDF"
            );
            assert!(
                mjcf_spec.joints.iter().any(|j| j.name == joint_name),
                "junta canônica '{joint_name}' ausente no MJCF"
            );
        }
    }

    #[test]
    fn exported_urdf_is_byte_identical_to_checked_in_model() {
        let generated = export_humanoid_33dof_urdf(&KinematicExportConfig::default());
        let model_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(CANONICAL_URDF_REL_PATH);
        let checked_in = std::fs::read_to_string(&model_path).unwrap_or_else(|err| {
            panic!(
                "modelo URDF canônico ausente ou ilegível em {}: {err}",
                model_path.display()
            )
        });
        assert_eq!(
            generated, checked_in,
            "{CANONICAL_URDF_REL_PATH} divergiu de export_humanoid_33dof_urdf()"
        );
    }
}
