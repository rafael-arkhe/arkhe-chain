//! Contratos leves EtherCAT CiA 402 (33 DOF: 18 superiores + 15 inferiores),
//! preempção FSoE via `arkhe-barrier`, caixa postal sem bloqueio e protocolo IPC,
//! desacoplados do transporte físico `ethercrab` e sem dependência de `tokio`.

pub mod actuators;
pub mod barrier;
pub mod cia402;
pub mod ipc;
pub mod kinematics;
pub mod ring;
pub mod sdo;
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
    PreemptionSummary, DEFAULT_SOCKET_PATH, MAX_IPC_FRAME_BYTES,
};
pub use kinematics::{
    CollisionEnvelope, CollisionGeometry, HumanoidModelValidator, InertiaTensor, InertialSpec,
    JointKinematicSpec, KinematicJointType, KinematicModel33Dof, LinkSpec, ModelValidationError,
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
pub use telemetry::{
    encode_transport_kind, BusTelemetrySnapshot, NonBlockingBusMailbox, RtTelemetryState,
    TelemetrySeqlock, EVIDENCE_RING_CAPACITY, MAX_JITTER_BUDGET_NS, MAX_TRANSPORT_KIND_BYTES,
    NOMINAL_CYCLE_PERIOD_US,
};
