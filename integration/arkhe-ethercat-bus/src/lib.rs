//! Mestre EtherCAT nativo em Rust baseado em `ethercrab` com topologia de anel
//! redundante em dois domínios independentes (`UpperBody` 18 DOF e `LowerBody` 15 DOF),
//! mapeamento CiA 402 de 33 DOF, supervisão obrigatória via `arkhe-barrier` e modo de
//! simulação em memória (`sim-test-only`) para validação determinística em CI.

pub use arkhe_ethercat_types::{actuators, barrier, cia402, ipc, sdo, telemetry};

pub mod daemon;
pub mod master;
pub mod mcap_ros2;
pub mod ring;
#[cfg(feature = "ros2-signed-commands")]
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
    PassThroughContainmentGate, PhysicsEngineKind, SceneDescriptor, SimBackendError, SimClock,
    SimClockMode, SimContractError, SimFaultReason, SimJointState, SimPhysicsBackend, SimStepInput,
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
    DaemonConfig, DaemonError, EtherCatDaemonHandle, UdsServerLimits,
    DEFAULT_IPC_CLIENT_IDLE_TIMEOUT_MS, DEFAULT_MAX_IPC_CLIENTS, IPC_COMMAND_POOL_SLOTS,
    MAX_CONTROL_SLOTS_PER_TICK, MAX_STEP_ACTIONS_PER_TICK,
};
pub use ipc::{
    decode_ethercat_ipc_json, AuthorizationRequest, AuthorizedStepRequest, IpcRequest, IpcResponse,
    PreemptionSummary, DEFAULT_SOCKET_PATH, IPC_ERR_FAULT_INJECTION_DISABLED, MAX_IPC_FRAME_BYTES,
};
pub use master::{EtherCatMaster, MasterError};
pub use mcap_ros2::{
    build_imu_message, build_joint_states_message, build_safety_state_message,
    canonical_foxglove_schemas, crc32_ieee, read_telemetry_frame_from_seqlock,
    validate_bus_snapshot_for_export, BoundedReadOnlyRos2Bridge, FoxgloveImuMessage,
    FoxgloveJointStatesMessage, FoxgloveQuaternion, FoxgloveTimestamp, FoxgloveVector3,
    InMemoryRos2ReadOnlySink, McapEpisodeReader, McapEpisodeWriter, ProprioceptiveImuSnapshot,
    SafetyPlaneStateMessage, SafetyPlaneTelemetryState, TelemetrySampleBundle,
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
#[cfg(feature = "ros2-signed-commands")]
pub use ros2_bridge::{
    compute_ros2_command_intent_digest, AuthorizedCommand, BridgeRejectReason,
    FailClosedRos2Bridge, IncomingRos2Command, Ros2BridgeBoundary, Ros2BridgeConfig,
    Ros2PublishedFrame, Ros2TelemetryPayload, Ros2TfTransform, Ros2Topic,
    DEFAULT_ROS2_NONCE_TTL_MS, MAX_ACTIVE_ROS2_NONCES, MAX_ROS2_COMMAND_AGE_NS,
    ROS2_COMMAND_INTENT_DOMAIN, TOPIC_TF,
};
#[cfg(any(test, feature = "sim-test-only"))]
pub use safety_mcu::LocalSimMcuAuditSigner;
pub use safety_mcu::{
    safety_limits_from_actuator_map, FailClosedMcuAuditSigner, McuAuditSigner, McuAuditSignerError,
    SafetyMcuBusError, SafetyMcuCycleReport, SafetyMcuEtherCatBridge,
};
pub use sdo::{
    coe_index, SdoAddress, SdoChannel, SdoError, SdoOperation, SdoRequest, SdoResponse, SdoValue,
};
pub use sim_to_real::{
    Deterministic33DofBackend, MujocoCpuBaselineBackend, MujocoMjcfBackend, SimRunSummary,
    SimToRealHarness,
};
pub use telemetry::{
    BusTelemetrySnapshot, DeterministicMcapReader, DeterministicMcapWriter, McapChannelSchema,
    McapReadPolicy, McapReplayError, McapReplaySummary, NonBlockingBusMailbox, ReadOnlyRos2Bridge,
    RoboticsTelemetryFrame, Ros2BridgeDirection, Ros2BridgeError, Ros2BridgeMetrics,
    Ros2PublishedMessage, Ros2ReadOnlySink, RtTelemetryState, TelemetrySeqlock,
    DEFAULT_FOXGLOVE_SCHEMA_NAME, DEFAULT_FOXGLOVE_TELEMETRY_TOPIC, EVIDENCE_RING_CAPACITY,
    MAX_JITTER_BUDGET_NS, MAX_MCAP_FILE_BYTES, MAX_TRANSPORT_KIND_BYTES, MCAP_MAGIC,
    MCAP_MESSAGE_ENCODING_JSON, MCAP_PROFILE_ROBOTICS, MCAP_SCHEMA_ENCODING_JSONSCHEMA,
    NOMINAL_CYCLE_PERIOD_US, SCHEMA_ARKHE_SAFETY_STATE, SCHEMA_FOXGLOVE_IMU,
    SCHEMA_FOXGLOVE_JOINT_STATES, TOPIC_IMU, TOPIC_JOINT_STATES, TOPIC_SAFETY_STATE,
};
