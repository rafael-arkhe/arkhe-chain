//! Mestre EtherCAT nativo em Rust baseado em `ethercrab` com topologia de anel
//! redundante de duas portas, mapeamento CiA 402 de 33 DOF (18 superiores e 15
//! inferiores), supervisão obrigatória via `arkhe-barrier` e modo de simulação
//! em memória para validação determinística em CI.

pub mod actuators;
pub mod barrier;
pub mod cia402;
pub mod master;
pub mod ring;
pub mod sdo;

pub use actuators::{
    ActuatorGroup, ActuatorMap, JointCommand, JointFeedback, JointId, JointLimits, JointSpec,
    SafetyViolation, DOF_COUNT, LOWER_DOF_COUNT, UPPER_DOF_COUNT,
};
pub use barrier::{
    BarrierError, BarrierSupervisor, EtherCatPreemptionDriver, ReconciliationRecord, SafeStopMode,
};
pub use cia402::{Cia402State, OperationMode, RxPdo, TxPdo, RX_PDO_BYTES, TX_PDO_BYTES};
pub use master::{
    BusTelemetrySnapshot, EtherCatMaster, MasterError, NonBlockingBusMailbox,
    EVIDENCE_RING_CAPACITY, MAX_JITTER_BUDGET_NS, NOMINAL_CYCLE_PERIOD_US,
};
pub use ring::{
    pack_rx_pdos, reconcile_dual_port_cycle, unpack_tx_pdos, EtherCrabError,
    EtherCrabHardwareConfig, EtherCrabRedundantRing, InMemoryRedundantRing, PortExchangeMetrics,
    PortId, RedundantRingTransport, RingCycleReport, RingFaultEvent, RingHealth, TransportMode,
    ETHERCRAB_MAX_PDI_BYTES, ETHERCRAB_PDU_DATA_BYTES, ETHERCRAB_PDU_FRAMES, EXPECTED_RING_WKC,
    WKC_PER_SLAVE,
};
pub use sdo::{
    coe_index, SdoAddress, SdoChannel, SdoError, SdoOperation, SdoRequest, SdoResponse, SdoValue,
};
