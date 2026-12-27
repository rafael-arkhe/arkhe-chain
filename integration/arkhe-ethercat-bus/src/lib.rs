//! Mestre EtherCAT nativo em Rust baseado em `ethercrab` com topologia de anel
//! redundante em dois domínios independentes (`UpperBody` 18 DOF e `LowerBody` 15 DOF),
//! mapeamento CiA 402 de 33 DOF, supervisão obrigatória via `arkhe-barrier` e modo de
//! simulação em memória (`sim-test-only`) para validação determinística em CI.

pub use arkhe_ethercat_types::{actuators, barrier, cia402, ipc, sdo, telemetry};

pub mod daemon;
pub mod master;
pub mod mcap_export;
pub mod mcap_foxglove;
pub mod mcap_ros2;
pub mod ring;
pub mod ros2_bridge;
pub mod safety_mcu;
pub mod sim_to_real;

pub use actuators::{
    ActuatorGroup, ActuatorMap, JointCommand, JointFeedback, JointId, JointLimits, JointSpec,
    SafetyViolation, DOF_COUNT, LOWER_DOF_COUNT, UPPER_DOF_COUNT,
};
pub use arkhe_ethercat_types::sim_to_real::{
    ContainmentGateHook, ContainmentVetoVerdict, DeterministicSimClock, DomainPerturbationProfile,
    DomainRandomizationConfig, GroundContactState, IntegratorKind, JointPhysicsState33Dof,
    PhysicsBackend33Dof, PhysicsEngineKind, SceneDescriptor, SimBackendError, SimClock,
    SimContractError, SimFaultReason, SimJointState, SimPhysicsBackend, SimStepInput,
    SimStepOutput, SimStepTelemetry, SimToRealVerdict, SystemMonotonicClock, CONTROL_BUDGET_P99_NS,
    DEFAULT_MJCF_MODEL_PATH, DEFAULT_MUJOCO_RUNNER_SCRIPT, MAX_BUS_DELAY_CYCLES,
    MAX_GROUND_FRICTION, MAX_MASS_SCALE, MIN_GROUND_FRICTION, MIN_MASS_SCALE, NOMINAL_GRAVITY_MPS2,
    NOMINAL_PELVIS_HEIGHT_M, NOMINAL_SIM_DT_S, SIM_CONTROL_BUDGET_US,
};
#[cfg(feature = "sim-test-only")]
pub use barrier::SimulatedFsoePlcBridge;
pub use barrier::{
    BarrierError, BarrierSupervisor, EtherCatPreemptionDriver, EtherCatPreemptionTransport,
    FailClosedDisconnectedTransport, FailClosedFsoePlcBridge, ReconciliationRecord,
    RedundantRingPreemptionTransport, SafeStopMode, WatchdogEscalationStage,
    RECONCILIATION_RING_CAPACITY,
};
pub use cia402::{Cia402State, OperationMode, RxPdo, TxPdo, RX_PDO_BYTES, TX_PDO_BYTES};
pub use daemon::{
    DaemonConfig, DaemonError, EtherCatDaemonHandle, IPC_COMMAND_POOL_SLOTS,
    MAX_CONTROL_SLOTS_PER_TICK, MAX_STEP_ACTIONS_PER_TICK,
};
pub use ipc::{
    decode_ethercat_ipc_json, AuthorizationRequest, AuthorizedStepRequest, IpcRequest, IpcResponse,
    PreemptionSummary, DEFAULT_SOCKET_PATH, MAX_IPC_FRAME_BYTES,
};
pub use master::{EtherCatMaster, MasterError};
pub use mcap_export::{
    build_imu_message, build_joint_states_message, build_safety_state_message, crc32_ieee,
    decode_mcap_v0, DecodedMcapChannel, DecodedMcapMessage, DecodedMcapRecording,
    DecodedMcapSchema, FoxgloveImuMessage, FoxgloveJointStatesMessage, FoxgloveQuaternion,
    FoxgloveTimestamp, FoxgloveVector3, McapExportError, McapFinalizeSummary,
    McapTelemetryRecorder, ProprioceptiveImuSnapshot, SafetyPlaneStateMessage,
    SafetyPlaneTelemetryState, TelemetryRecorder, TelemetrySampleBundle, SCHEMA_ARKHE_SAFETY_STATE,
    SCHEMA_FOXGLOVE_IMU, SCHEMA_FOXGLOVE_JOINT_STATES, TOPIC_IMU, TOPIC_JOINT_STATES,
    TOPIC_SAFETY_STATE,
};
pub use mcap_foxglove::{
    canonical_foxglove_schemas, read_mcap_recording, validate_bus_telemetry_snapshot,
    DecodedMcapMessage as FoxgloveDecodedMcapMessage, FoxgloveSchemaSpec, McapChannelRecord,
    McapExportError as FoxgloveMcapExportError, McapHeaderInfo, McapRecording, McapSchemaRecord,
    McapStatisticsRecord, McapTelemetryWriter, ProprioceptiveTelemetryRecord, RecordingStats,
    SafetyJointLimitSnapshot, SafetyPlane33DofSnapshot,
    TelemetryRecorder as OfflineTelemetryRecorder, BUS_TELEMETRY_SCHEMA_JSON,
    CHANNEL_ID_BUS_TELEMETRY, CHANNEL_ID_PROPRIOCEPTIVE, CHANNEL_ID_SAFETY_PLANE,
    FOXGLOVE_MESSAGE_ENCODING_JSON, FOXGLOVE_SCHEMA_ENCODING_JSONSCHEMA, MCAP_LIBRARY,
    MCAP_PROFILE, PROPRIOCEPTIVE_SCHEMA_JSON, SAFETY_PLANE_SCHEMA_JSON, SCHEMA_ID_BUS_TELEMETRY,
    SCHEMA_ID_PROPRIOCEPTIVE, SCHEMA_ID_SAFETY_PLANE, SCHEMA_NAME_BUS_TELEMETRY,
    SCHEMA_NAME_PROPRIOCEPTIVE, SCHEMA_NAME_SAFETY_PLANE, TOPIC_BUS_TELEMETRY,
    TOPIC_PROPRIOCEPTIVE_STATE, TOPIC_SAFETY_PLANE_33DOF,
};
pub use mcap_ros2::{
    read_telemetry_frame_from_seqlock, BoundedReadOnlyRos2Bridge, InMemoryRos2ReadOnlySink,
    McapEpisodeReader, McapEpisodeWriter,
};
#[cfg(any(test, feature = "sim-test-only"))]
pub use ring::InMemoryRedundantRing;
pub use ring::{
    active_ethercrab_storage_allocations, reconcile_domain_ring_cycle,
    reconcile_dual_group_ring_cycle, reconcile_group_ring_cycle, reconcile_ring_cycle,
    validate_domain_station_aliases, DualRingCycleReport, DualRingTransport, EtherCrabDualRing,
    EtherCrabDualRingConfig, EtherCrabHardwareConfig, EtherCrabRedundantRing,
    EtherCrabTransportError, GroupRingCycleReport, PortId, RedundantRingTransport, RingCycleReport,
    RingDomain, RingFaultEvent, RingHealth, StationAliasTable, TransportMode,
    DEFAULT_PDU_TIMEOUT_US, EXPECTED_LOWER_WKC, EXPECTED_RING_WKC, EXPECTED_UPPER_WKC,
    LOWER_RING_WKC, UPPER_RING_WKC, WKC_PER_SLAVE,
};
pub use ros2_bridge::{
    compute_ros2_command_intent_digest, AuthorizedCommand, BridgeRejectReason,
    FailClosedRos2Bridge, IncomingRos2Command, Ros2BridgeBoundary, Ros2PublishedFrame,
    Ros2TelemetryPayload, Ros2TfTransform, Ros2Topic, MAX_ROS2_COMMAND_AGE_NS,
    ROS2_COMMAND_INTENT_DOMAIN, TOPIC_TF,
};
pub use safety_mcu::{
    safety_limits_from_actuator_map, SafetyMcuBusError, SafetyMcuCycleReport,
    SafetyMcuEtherCatBridge,
};
pub use sdo::{
    coe_index, SdoAddress, SdoChannel, SdoError, SdoOperation, SdoRequest, SdoResponse, SdoValue,
};
pub use sim_to_real::{
    Deterministic33DofBackend, MujocoCpuBaselineBackend, MujocoMjcfBackend, SimRunSummary,
    SimToRealHarness as ContainmentSimToRealHarness, SimToRealSuiteHarness as SimToRealHarness,
};
pub use telemetry::{
    BusTelemetrySnapshot, DeterministicMcapReader, DeterministicMcapWriter, McapChannelSchema,
    McapReplayError, McapReplaySummary, NonBlockingBusMailbox, ReadOnlyRos2Bridge,
    RoboticsTelemetryFrame, Ros2BridgeDirection, Ros2BridgeError, Ros2BridgeMetrics,
    Ros2PublishedMessage, Ros2ReadOnlySink, RtTelemetryState, TelemetrySeqlock,
    DEFAULT_FOXGLOVE_SCHEMA_NAME, DEFAULT_FOXGLOVE_TELEMETRY_TOPIC, EVIDENCE_RING_CAPACITY,
    MAX_JITTER_BUDGET_NS, MAX_TRANSPORT_KIND_BYTES, MCAP_MAGIC, MCAP_PROFILE_ROBOTICS,
    NOMINAL_CYCLE_PERIOD_US,
};
