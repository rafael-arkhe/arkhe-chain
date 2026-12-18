//! Mestre EtherCAT nativo em Rust baseado em `ethercrab` com topologia de anel
//! redundante de duas portas, mapeamento CiA 402 de 33 DOF (18 superiores e 15
//! inferiores), supervisão obrigatória via `arkhe-barrier` e modo de simulação
//! em memória para validação determinística em CI.

pub mod actuators;
pub mod barrier;
pub mod cia402;
pub mod daemon;
pub mod ipc;
pub mod master;
pub mod ring;
pub mod safety_mcu;
pub mod sdo;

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
pub use daemon::{
    DaemonConfig, DaemonError, EtherCatDaemonHandle, IPC_COMMAND_POOL_SLOTS,
    MAX_CONTROL_SLOTS_PER_TICK, MAX_STEP_ACTIONS_PER_TICK,
};
pub use ipc::{
    AuthorizationRequest, AuthorizedStepRequest, IpcRequest, IpcResponse, PreemptionSummary,
    DEFAULT_SOCKET_PATH, MAX_IPC_FRAME_BYTES,
};
pub use master::{
    BusTelemetrySnapshot, EtherCatMaster, MasterError, NonBlockingBusMailbox, RtTelemetryState,
    TelemetrySeqlock, EVIDENCE_RING_CAPACITY, MAX_JITTER_BUDGET_NS, NOMINAL_CYCLE_PERIOD_US,
};
#[cfg(any(test, feature = "sim-test-only"))]
pub use ring::InMemoryRedundantRing;
pub use ring::{
    active_ethercrab_storage_allocations, reconcile_dual_group_ring_cycle,
    reconcile_group_ring_cycle, reconcile_ring_cycle, validate_domain_station_aliases,
    DualRingCycleReport, DualRingTransport, EtherCrabDualRing, EtherCrabDualRingConfig,
    EtherCrabHardwareConfig, EtherCrabRedundantRing, EtherCrabTransportError, GroupRingCycleReport,
    PortId, RedundantRingTransport, RingCycleReport, RingDomain, RingFaultEvent, RingHealth,
    StationAliasTable, TransportMode, DEFAULT_PDU_TIMEOUT_US, EXPECTED_LOWER_WKC,
    EXPECTED_RING_WKC, EXPECTED_UPPER_WKC, LOWER_RING_WKC, MAX_DOMAIN_DOFS, UPPER_RING_WKC,
    WKC_PER_SLAVE,
};
pub use safety_mcu::{
    safety_limits_from_actuator_map, SafetyMcuBusError, SafetyMcuCycleReport,
    SafetyMcuEtherCatBridge,
};
pub use sdo::{
    coe_index, SdoAddress, SdoChannel, SdoError, SdoOperation, SdoRequest, SdoResponse, SdoValue,
};
