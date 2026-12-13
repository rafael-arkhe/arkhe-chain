//! Topologia de anel redundante EtherCAT com envio simultâneo nas portas
//! primária e secundária, reconciliação do Working Counter (WKC) por ciclo
//! e modo de simulação em memória para testes de injeção de falha em CI.

use crate::actuators::{ActuatorMap, JointId, DOF_COUNT};
use crate::cia402::{Cia402State, RxPdo, TxPdo, RX_PDO_BYTES, TX_PDO_BYTES};
use crate::sdo::{
    coe_index, SdoAddress, SdoError, SdoOperation, SdoRequest, SdoResponse, SdoValue,
};
use ethercrab::subdevice_group::{DcConfiguration, HasDc, NoDc, Op};
use ethercrab::{
    DefaultLock, MainDevice, MainDeviceConfig, PduStorage, RetryBehaviour, SubDeviceGroup, Timeouts,
};
use ethercrab_wire::{EtherCrabWireRead, EtherCrabWireWrite};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

/// Número de quadros no ring buffer de PDU EtherCrab (potência de 2).
pub const ETHERCRAB_PDU_FRAMES: usize = 16;
/// Capacidade máxima de escravos no grupo EtherCrab (potência de 2 >= `DOF_COUNT` = 33).
pub const ETHERCRAB_MAX_SUBDEVICES: usize = 64;
/// Tamanho máximo de payload PDU EtherCAT por quadro Ethernet.
pub const ETHERCRAB_PDU_DATA_BYTES: usize = PduStorage::element_size(1500);
/// Tamanho máximo do Process Data Image (PDI) para 33 drives CiA 402 (RxPDO + TxPDO + margem).
pub const ETHERCRAB_MAX_PDI_BYTES: usize = 2048;

/// Modo de transporte ativo do barramento EtherCAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    /// Transporte de hardware real via `ethercrab` sobre interfaces Ethernet duplas.
    Hardware,
    /// Simulador determinístico em memória (`InMemoryRedundantRing`).
    Simulation,
}

/// Contribuição esperada de Working Counter por escravo em um ciclo LRW (leitura + escrita).
pub const WKC_PER_SLAVE: u16 = 3;
/// Working Counter total esperado para todos os 33 drives operacionais.
pub const EXPECTED_RING_WKC: u16 = (DOF_COUNT as u16) * WKC_PER_SLAVE;

/// Identificação das duas portas Ethernet do anel redundante.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortId {
    /// Interface Ethernet primária (ex.: `eth0`).
    Primary,
    /// Interface Ethernet secundária de fechamento do anel (ex.: `eth1`).
    Secondary,
}

/// Estado de integridade física do anel redundante a cada ciclo PDO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RingHealth {
    /// Anel fechado íntegro: todos os 33 escravos respondem pela porta primária.
    Healthy,
    /// Quebra simples de cabo detectada e compensada em um único ciclo via tráfego bidirecional.
    DegradedSingleBreak {
        /// Índice do escravo imediatamente anterior ao ponto de ruptura (`None` se antes do escravo 0).
        break_after_slave: Option<usize>,
        primary_wkc: u16,
        secondary_wkc: u16,
    },
    /// Perda dupla de enlace: ao menos um escravo ficou isolado em ambas as portas.
    DoubleBreakFault {
        reconciled_wkc: u16,
        expected_wkc: u16,
    },
}

impl RingHealth {
    /// Retorna `true` se todos os 33 escravos continuam acessíveis sem queda operacional.
    pub const fn all_slaves_reachable(self) -> bool {
        matches!(self, Self::Healthy | Self::DegradedSingleBreak { .. })
    }
}

/// Relatório determinístico de uma troca cíclica PDO no anel redundante (sem alocação).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingCycleReport {
    pub cycle_seq: u64,
    pub primary_wkc: u16,
    pub secondary_wkc: u16,
    pub reconciled_wkc: u16,
    pub expected_wkc: u16,
    pub health: RingHealth,
    pub bidirectional_active: bool,
    /// Desvio estimado de Distributed Clocks (DC) em nanossegundos.
    pub dc_offset_ns: i64,
}

/// Evento compacto de falha de anel armazenado em buffer circular pré-alocado de evidências.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingFaultEvent {
    pub cycle_seq: u64,
    pub health: RingHealth,
    pub primary_wkc: u16,
    pub secondary_wkc: u16,
    pub reconciled_wkc: u16,
    pub evidence_digest: [u8; 32],
}

impl RingFaultEvent {
    /// Cria um evento de falha de anel com digest criptográfico BLAKE3 (sem alocação no heap).
    pub fn from_report(report: &RingCycleReport) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:ETHERCAT:RING_FAULT:v1\0");
        hasher.update(&report.cycle_seq.to_le_bytes());
        hasher.update(&report.primary_wkc.to_le_bytes());
        hasher.update(&report.secondary_wkc.to_le_bytes());
        hasher.update(&report.reconciled_wkc.to_le_bytes());
        let evidence_digest = *hasher.finalize().as_bytes();
        Self {
            cycle_seq: report.cycle_seq,
            health: report.health,
            primary_wkc: report.primary_wkc,
            secondary_wkc: report.secondary_wkc,
            reconciled_wkc: report.reconciled_wkc,
            evidence_digest,
        }
    }
}

/// Configuração de hardware real baseada em `ethercrab` para duas interfaces Linux `PREEMPT_RT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtherCrabHardwareConfig {
    pub primary_interface: String,
    pub secondary_interface: String,
    pub cycle_period_us: u64,
    pub max_jitter_us: u64,
    pub pdu_timeout_ms: u64,
}

impl EtherCrabHardwareConfig {
    /// Perfil padrão para barramento humanóide de 33 DOF a 1 kHz com jitter alvo < 100 µs.
    pub fn default_1khz(
        primary_interface: impl Into<String>,
        secondary_interface: impl Into<String>,
    ) -> Self {
        Self {
            primary_interface: primary_interface.into(),
            secondary_interface: secondary_interface.into(),
            cycle_period_us: 1_000,
            max_jitter_us: 100,
            pdu_timeout_ms: 5,
        }
    }

    /// Constrói `ethercrab::Timeouts` aderente ao orçamento de tempo real.
    pub fn ethercrab_timeouts(&self) -> Timeouts {
        Timeouts {
            state_transition: Duration::from_secs(5),
            pdu: Duration::from_millis(self.pdu_timeout_ms),
            eeprom: Duration::from_millis(10),
            wait_loop_delay: Duration::from_micros(50),
            mailbox_echo: Duration::from_millis(100),
            mailbox_response: Duration::from_millis(1_000),
        }
    }

    /// Constrói `ethercrab::MainDeviceConfig` para instância EtherCrab do barramento.
    pub fn ethercrab_main_device_config(&self) -> MainDeviceConfig {
        MainDeviceConfig {
            dc_static_sync_iterations: 10_000,
            retry_behaviour: RetryBehaviour::None,
        }
    }
}

/// Abstração de transporte para anel redundante EtherCAT (hardware `ethercrab` ou simulador).
pub trait RedundantRingTransport {
    /// Executa uma troca síncrona de quadros PDO nas portas primária e secundária,
    /// reconciliando o Working Counter sem alocação dinâmica.
    fn exchange_pdo_ring(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> RingCycleReport;

    /// Executa uma transação assíncrona SDO fora do caminho crítico RT.
    fn execute_sdo(&mut self, request: &SdoRequest) -> SdoResponse;

    /// Retorna o estado atual de saúde do anel.
    fn ring_health(&self) -> RingHealth;

    /// Indica se o transporte opera sobre hardware real (`Hardware`) ou simulação (`Simulation`).
    fn transport_mode(&self) -> TransportMode;
}

/// Erros de inicialização e operação do transporte de hardware `EtherCrabRedundantRing`.
#[derive(Debug, Error)]
pub enum EtherCrabError {
    #[error("falha ao criar runtime assíncrono EtherCrab: {0}")]
    RuntimeInit(String),
    #[error("falha ao abrir interface de rede '{interface}' via EtherCrab: {source}")]
    InterfaceOpen {
        interface: String,
        #[source]
        source: std::io::Error,
    },
    #[error("falha ao inicializar barramento EtherCrab na porta {port:?}: {reason}")]
    BusInit { port: PortId, reason: String },
    #[error("falha ao configurar Distributed Clocks na porta {port:?}: {reason}")]
    DcConfig { port: PortId, reason: String },
    #[error("falha ao transicionar escravos para estado OP na porta {port:?}: {reason}")]
    OpTransition { port: PortId, reason: String },
}

/// Métricas retornadas por uma única porta Ethernet em um ciclo PDO EtherCrab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PortExchangeMetrics {
    pub wkc: u16,
    pub slaves_served: usize,
    pub dc_offset_ns: Option<i64>,
    pub link_ok: bool,
}

/// Empacota os 33 quadros `RxPdo` em buffer pré-alocado compatível com `ethercrab-wire` (zero alocação).
pub fn pack_rx_pdos(
    tx_commands: &[RxPdo; DOF_COUNT],
    wire_buf: &mut [u8; RX_PDO_BYTES * DOF_COUNT],
) {
    for (i, cmd) in tx_commands.iter().enumerate() {
        let start = i * RX_PDO_BYTES;
        cmd.pack_to_slice_unchecked(&mut wire_buf[start..start + RX_PDO_BYTES]);
    }
}

/// Desempacota os 33 quadros `TxPdo` a partir do buffer pré-alocado `ethercrab-wire`.
pub fn unpack_tx_pdos(
    wire_buf: &[u8; TX_PDO_BYTES * DOF_COUNT],
    rx_feedback: &mut [TxPdo; DOF_COUNT],
) {
    for (i, slot) in rx_feedback.iter_mut().enumerate() {
        let start = i * TX_PDO_BYTES;
        if let Ok(tx) = TxPdo::unpack_from_slice(&wire_buf[start..start + TX_PDO_BYTES]) {
            *slot = tx;
        }
    }
}

/// Reconcilia os resultados WKC e Distributed Clocks das portas primária e secundária
/// em um único ciclo PDO sem alocação no heap.
pub fn reconcile_dual_port_cycle(
    cycle_seq: u64,
    primary: PortExchangeMetrics,
    secondary: PortExchangeMetrics,
    served_mask: &[bool; DOF_COUNT],
) -> RingCycleReport {
    let served_count = served_mask.iter().filter(|&&s| s).count();
    let reconciled_wkc = (served_count as u16)
        .saturating_mul(WKC_PER_SLAVE)
        .min(EXPECTED_RING_WKC);

    let primary_full = primary.link_ok && primary.wkc >= EXPECTED_RING_WKC;
    let secondary_full = secondary.link_ok && secondary.wkc >= EXPECTED_RING_WKC;
    let ring_closed = primary_full && secondary_full;

    let health = if ring_closed && reconciled_wkc == EXPECTED_RING_WKC {
        RingHealth::Healthy
    } else if reconciled_wkc == EXPECTED_RING_WKC {
        let break_after = if primary.slaves_served == 0 {
            None
        } else {
            Some(primary.slaves_served.saturating_sub(1).min(DOF_COUNT - 1))
        };
        RingHealth::DegradedSingleBreak {
            break_after_slave: break_after,
            primary_wkc: primary.wkc,
            secondary_wkc: secondary.wkc,
        }
    } else {
        RingHealth::DoubleBreakFault {
            reconciled_wkc,
            expected_wkc: EXPECTED_RING_WKC,
        }
    };

    let bidirectional_active = !ring_closed && health.all_slaves_reachable();
    let dc_offset_ns = match (primary.dc_offset_ns, secondary.dc_offset_ns) {
        (Some(p), Some(s)) => {
            if p.unsigned_abs() >= s.unsigned_abs() {
                p
            } else {
                s
            }
        }
        (Some(p), None) => p,
        (None, Some(s)) => s,
        (None, None) => 0,
    };

    RingCycleReport {
        cycle_seq,
        primary_wkc: primary.wkc,
        secondary_wkc: secondary.wkc,
        reconciled_wkc,
        expected_wkc: EXPECTED_RING_WKC,
        health,
        bidirectional_active,
        dc_offset_ns,
    }
}

type EtherCrabPduStorage = PduStorage<ETHERCRAB_PDU_FRAMES, ETHERCRAB_PDU_DATA_BYTES>;

enum OperationalGroup {
    WithDc(
        SubDeviceGroup<ETHERCRAB_MAX_SUBDEVICES, ETHERCRAB_MAX_PDI_BYTES, DefaultLock, Op, HasDc>,
    ),
    WithoutDc(
        SubDeviceGroup<ETHERCRAB_MAX_SUBDEVICES, ETHERCRAB_MAX_PDI_BYTES, DefaultLock, Op, NoDc>,
    ),
}

impl OperationalGroup {
    fn len(&self) -> usize {
        match self {
            Self::WithDc(g) => g.len(),
            Self::WithoutDc(g) => g.len(),
        }
    }

    fn write_outputs_from_wire(
        &self,
        maindevice: &MainDevice<'static>,
        wire_rx: &[u8; RX_PDO_BYTES * DOF_COUNT],
        reverse_order: bool,
    ) {
        let count = self.len().min(DOF_COUNT);
        for local_idx in 0..count {
            let ring_idx = if reverse_order {
                DOF_COUNT - 1 - local_idx
            } else {
                local_idx
            };
            let src = &wire_rx[ring_idx * RX_PDO_BYTES..(ring_idx + 1) * RX_PDO_BYTES];
            match self {
                Self::WithDc(g) => {
                    if let Ok(sub) = g.subdevice(maindevice, local_idx) {
                        let mut out = sub.outputs_raw_mut();
                        let copy_len = out.len().min(RX_PDO_BYTES);
                        out[..copy_len].copy_from_slice(&src[..copy_len]);
                    }
                }
                Self::WithoutDc(g) => {
                    if let Ok(sub) = g.subdevice(maindevice, local_idx) {
                        let mut out = sub.outputs_raw_mut();
                        let copy_len = out.len().min(RX_PDO_BYTES);
                        out[..copy_len].copy_from_slice(&src[..copy_len]);
                    }
                }
            }
        }
    }

    fn read_inputs_to_wire(
        &self,
        maindevice: &MainDevice<'static>,
        wire_tx: &mut [u8; TX_PDO_BYTES * DOF_COUNT],
        served: &mut [bool; DOF_COUNT],
        reverse_order: bool,
        reachable_slaves: usize,
    ) {
        let count = self.len().min(reachable_slaves).min(DOF_COUNT);
        for local_idx in 0..count {
            let ring_idx = if reverse_order {
                DOF_COUNT - 1 - local_idx
            } else {
                local_idx
            };
            if served[ring_idx] {
                continue;
            }
            let dst = &mut wire_tx[ring_idx * TX_PDO_BYTES..(ring_idx + 1) * TX_PDO_BYTES];
            match self {
                Self::WithDc(g) => {
                    if let Ok(sub) = g.subdevice(maindevice, local_idx) {
                        let inp = sub.inputs_raw();
                        let copy_len = inp.len().min(TX_PDO_BYTES);
                        dst[..copy_len].copy_from_slice(&inp[..copy_len]);
                        served[ring_idx] = true;
                    }
                }
                Self::WithoutDc(g) => {
                    if let Ok(sub) = g.subdevice(maindevice, local_idx) {
                        let inp = sub.inputs_raw();
                        let copy_len = inp.len().min(TX_PDO_BYTES);
                        dst[..copy_len].copy_from_slice(&inp[..copy_len]);
                        served[ring_idx] = true;
                    }
                }
            }
        }
    }

    async fn exchange(
        &self,
        maindevice: &'static MainDevice<'static>,
    ) -> Result<(u16, Option<i64>), ethercrab::error::Error> {
        match self {
            Self::WithDc(g) => {
                let resp = g.tx_rx_dc(maindevice).await?;
                let dc_ns =
                    i64::try_from(resp.extra.cycle_start_offset.as_nanos()).unwrap_or(i64::MAX);
                Ok((resp.working_counter, Some(dc_ns)))
            }
            Self::WithoutDc(g) => {
                let resp = g.tx_rx(maindevice).await?;
                Ok((resp.working_counter, None))
            }
        }
    }

    async fn execute_sdo_on_subdevice(
        &self,
        maindevice: &MainDevice<'static>,
        local_idx: usize,
        request: &SdoRequest,
    ) -> Result<Option<SdoValue>, SdoError> {
        let index = request.address.index;
        let subindex = request.address.subindex;
        match self {
            Self::WithDc(g) => {
                let sub = g
                    .subdevice(maindevice, local_idx)
                    .map_err(|_| SdoError::SlaveUnreachable)?;
                run_ethercrab_sdo(&sub, index, subindex, &request.operation).await
            }
            Self::WithoutDc(g) => {
                let sub = g
                    .subdevice(maindevice, local_idx)
                    .map_err(|_| SdoError::SlaveUnreachable)?;
                run_ethercrab_sdo(&sub, index, subindex, &request.operation).await
            }
        }
    }
}

async fn run_ethercrab_sdo<S>(
    sub: &ethercrab::SubDeviceRef<'_, S>,
    index: u16,
    subindex: u8,
    operation: &SdoOperation,
) -> Result<Option<SdoValue>, SdoError>
where
    S: std::ops::Deref<Target = ethercrab::SubDevice>,
{
    match operation {
        SdoOperation::Read => match (index, subindex) {
            coe_index::ERROR_REGISTER => sub
                .sdo_read::<u8>(index, subindex)
                .await
                .map(|v| Some(SdoValue::U8(v)))
                .map_err(|_| SdoError::SlaveUnreachable),
            coe_index::MANUFACTURER_DEVICE_NAME => sub
                .sdo_read::<[u8; 64]>(index, subindex)
                .await
                .map(|raw| {
                    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    Some(SdoValue::Text(
                        String::from_utf8_lossy(&raw[..end]).into_owned(),
                    ))
                })
                .map_err(|_| SdoError::SlaveUnreachable),
            coe_index::STATUSWORD | coe_index::MAX_TORQUE => sub
                .sdo_read::<u16>(index, subindex)
                .await
                .map(|v| Some(SdoValue::U16(v)))
                .map_err(|_| SdoError::SlaveUnreachable),
            coe_index::MAX_PROFILE_VELOCITY => sub
                .sdo_read::<u32>(index, subindex)
                .await
                .map(|v| Some(SdoValue::U32(v)))
                .map_err(|_| SdoError::SlaveUnreachable),
            coe_index::SOFTWARE_POSITION_LIMIT_MIN
            | coe_index::SOFTWARE_POSITION_LIMIT_MAX
            | coe_index::DRIVE_TEMPERATURE_C => sub
                .sdo_read::<f32>(index, subindex)
                .await
                .map(|v| Some(SdoValue::F32(v)))
                .map_err(|_| SdoError::SlaveUnreachable),
            _ => sub
                .sdo_read::<u32>(index, subindex)
                .await
                .map(|v| Some(SdoValue::U32(v)))
                .map_err(|_| SdoError::ObjectNotFound { index, subindex }),
        },
        SdoOperation::Write(val) => {
            let res = match val {
                SdoValue::U8(v) => sub.sdo_write(index, subindex, *v).await,
                SdoValue::I8(v) => sub.sdo_write(index, subindex, *v).await,
                SdoValue::U16(v) => sub.sdo_write(index, subindex, *v).await,
                SdoValue::U32(v) => sub.sdo_write(index, subindex, *v).await,
                SdoValue::I32(v) => sub.sdo_write(index, subindex, *v).await,
                SdoValue::F32(v) => sub.sdo_write(index, subindex, *v).await,
                SdoValue::Text(_) => {
                    return Err(SdoError::ReadOnlyObject { index, subindex });
                }
            };
            res.map(|()| None)
                .map_err(|_| SdoError::ReadOnlyObject { index, subindex })
        }
    }
}

struct EtherCrabPortHandle {
    storage_ptr: *mut EtherCrabPduStorage,
    maindevice_ptr: *mut MainDevice<'static>,
    group: Option<OperationalGroup>,
    tx_rx_handle: Option<tokio::task::JoinHandle<()>>,
    interface: String,
}

// SAFETY: `EtherCrabPortHandle` é possuído exclusivamente pela thread RT do barramento EtherCAT
// e só acessa `storage_ptr`/`maindevice_ptr` sob `&mut self` ou durante `Drop` após parar `tx_rx_handle`.
unsafe impl Send for EtherCrabPortHandle {}

impl EtherCrabPortHandle {
    fn open(
        runtime: &tokio::runtime::Runtime,
        port: PortId,
        interface: &str,
        config: &EtherCrabHardwareConfig,
    ) -> Result<Self, EtherCrabError> {
        let storage_box = Box::new(EtherCrabPduStorage::new());
        let storage_ptr = Box::into_raw(storage_box);
        // SAFETY: `storage_ptr` permanece vivo até o encerramento completo da tarefa TX/RX em `shutdown`.
        let storage_ref: &'static EtherCrabPduStorage = unsafe { &*storage_ptr };

        let (tx, rx, pdu_loop) = storage_ref
            .try_split()
            .map_err(|_| EtherCrabError::BusInit {
                port,
                reason: "falha ao dividir PduStorage EtherCrab".into(),
            })?;

        let tx_rx_future = ethercrab::std::tx_rx_task(interface, tx, rx).map_err(|source| {
            // SAFETY: `tx_rx_task` não foi agendado; recuperamos `storage_ptr` sem vazamento.
            unsafe { drop(Box::from_raw(storage_ptr)) };
            EtherCrabError::InterfaceOpen {
                interface: interface.to_string(),
                source,
            }
        })?;

        let tx_rx_handle = runtime.spawn(async move {
            let _ = tx_rx_future.await;
        });

        let maindevice_box = Box::new(MainDevice::new(
            pdu_loop,
            config.ethercrab_timeouts(),
            config.ethercrab_main_device_config(),
        ));
        let maindevice_ptr = Box::into_raw(maindevice_box);
        // SAFETY: `maindevice_ptr` permanece válido até `shutdown` onde `group` é descartado antes.
        let maindevice_ref: &'static MainDevice<'static> = unsafe { &*maindevice_ptr };

        let init_result: Result<OperationalGroup, EtherCrabError> = runtime.block_on(async {
            let group = maindevice_ref
                .init_single_group::<ETHERCRAB_MAX_SUBDEVICES, ETHERCRAB_MAX_PDI_BYTES>(
                    ethercrab::std::ethercat_now,
                )
                .await
                .map_err(|e| EtherCrabError::BusInit {
                    port,
                    reason: format!("{e:?}"),
                })?;

            let dc_conf = DcConfiguration {
                start_delay: Duration::from_millis(100),
                sync0_period: Duration::from_micros(config.cycle_period_us),
                sync0_shift: Duration::from_micros(config.cycle_period_us / 2),
            };

            let pre_op_pdi = group.into_pre_op_pdi(maindevice_ref).await.map_err(|e| {
                EtherCrabError::BusInit {
                    port,
                    reason: format!("{e:?}"),
                }
            })?;

            match pre_op_pdi.configure_dc_sync(maindevice_ref, dc_conf).await {
                Ok(dc_group) => {
                    let op = dc_group.into_op(maindevice_ref).await.map_err(|e| {
                        EtherCrabError::OpTransition {
                            port,
                            reason: format!("{e:?}"),
                        }
                    })?;
                    Ok(OperationalGroup::WithDc(op))
                }
                Err(_) => {
                    // Fallback limpo quando os escravos não anunciam relógio de referência DC.
                    let re_init = maindevice_ref
                        .init_single_group::<ETHERCRAB_MAX_SUBDEVICES, ETHERCRAB_MAX_PDI_BYTES>(
                            ethercrab::std::ethercat_now,
                        )
                        .await
                        .map_err(|e| EtherCrabError::DcConfig {
                            port,
                            reason: format!("{e:?}"),
                        })?;
                    let op = re_init.into_op(maindevice_ref).await.map_err(|e| {
                        EtherCrabError::OpTransition {
                            port,
                            reason: format!("{e:?}"),
                        }
                    })?;
                    Ok(OperationalGroup::WithoutDc(op))
                }
            }
        });

        match init_result {
            Ok(group) => Ok(Self {
                storage_ptr,
                maindevice_ptr,
                group: Some(group),
                tx_rx_handle: Some(tx_rx_handle),
                interface: interface.to_string(),
            }),
            Err(err) => {
                let mut partial = Self {
                    storage_ptr,
                    maindevice_ptr,
                    group: None,
                    tx_rx_handle: Some(tx_rx_handle),
                    interface: interface.to_string(),
                };
                partial.shutdown(runtime);
                Err(err)
            }
        }
    }

    fn maindevice(&self) -> &'static MainDevice<'static> {
        // SAFETY: válido durante toda a vida de `self` antes de `shutdown`.
        unsafe { &*self.maindevice_ptr }
    }

    fn shutdown(&mut self, runtime: &tokio::runtime::Runtime) {
        // 1. Descarta o grupo operacional antes de liberar o MainDevice.
        drop(self.group.take());

        // 2. Sinaliza o encerramento da tarefa TX/RX e libera o socket da interface NIC.
        if !self.maindevice_ptr.is_null() {
            // SAFETY: `group` já foi descartado e nenhum ciclo PDO está em voo.
            let maindevice = unsafe { Box::from_raw(self.maindevice_ptr) };
            self.maindevice_ptr = std::ptr::null_mut();
            let _pdu_loop = unsafe { maindevice.release_all() };
        }

        // 3. Aguarda encerramento limpo da tarefa TX/RX antes de liberar `PduStorage`.
        let mut task_stopped = true;
        if let Some(handle) = self.tx_rx_handle.take() {
            handle.abort();
            let waited = runtime
                .block_on(async { tokio::time::timeout(Duration::from_millis(250), handle).await });
            task_stopped = waited.is_ok();
        }

        if task_stopped && !self.storage_ptr.is_null() {
            // SAFETY: tarefa TX/RX e MainDevice encerrados; nenhuma referência restante.
            unsafe { drop(Box::from_raw(self.storage_ptr)) };
            self.storage_ptr = std::ptr::null_mut();
        }
    }
}

/// Transporte de hardware real em anel redundante EtherCAT baseado em `ethercrab`,
/// operando com duas interfaces Ethernet (`Primary` e `Secondary`), reconciliação
/// de Working Counter (WKC) por ciclo e leitura real de Distributed Clocks (DC).
pub struct EtherCrabRedundantRing {
    config: EtherCrabHardwareConfig,
    runtime: tokio::runtime::Runtime,
    primary: EtherCrabPortHandle,
    secondary: EtherCrabPortHandle,
    /// Buffers pré-alocados de serialização `ethercrab-wire` (zero alocação no laço RT).
    wire_rx_scratch: [u8; RX_PDO_BYTES * DOF_COUNT],
    wire_tx_scratch: [u8; TX_PDO_BYTES * DOF_COUNT],
    last_health: RingHealth,
}

impl EtherCrabRedundantRing {
    /// Abre as duas interfaces NIC configuradas via `ethercrab`, inicializa os
    /// `MainDevice` primário e secundário, configura DC sync e leva os drives a `OP`.
    pub fn connect(config: EtherCrabHardwareConfig) -> Result<Self, EtherCrabError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| EtherCrabError::RuntimeInit(e.to_string()))?;

        let primary = EtherCrabPortHandle::open(
            &runtime,
            PortId::Primary,
            &config.primary_interface,
            &config,
        )?;
        let secondary = match EtherCrabPortHandle::open(
            &runtime,
            PortId::Secondary,
            &config.secondary_interface,
            &config,
        ) {
            Ok(port) => port,
            Err(err) => {
                let mut primary_mut = primary;
                primary_mut.shutdown(&runtime);
                return Err(err);
            }
        };

        Ok(Self {
            config,
            runtime,
            primary,
            secondary,
            wire_rx_scratch: [0u8; RX_PDO_BYTES * DOF_COUNT],
            wire_tx_scratch: [0u8; TX_PDO_BYTES * DOF_COUNT],
            last_health: RingHealth::Healthy,
        })
    }

    /// Retorna a configuração de hardware ativa do barramento.
    pub fn config(&self) -> &EtherCrabHardwareConfig {
        &self.config
    }

    /// Retorna os nomes das interfaces primária e secundária abertas.
    pub fn interfaces(&self) -> (&str, &str) {
        (&self.primary.interface, &self.secondary.interface)
    }
}

impl Drop for EtherCrabRedundantRing {
    fn drop(&mut self) {
        self.primary.shutdown(&self.runtime);
        self.secondary.shutdown(&self.runtime);
    }
}

impl RedundantRingTransport for EtherCrabRedundantRing {
    fn exchange_pdo_ring(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> RingCycleReport {
        // 1. Empacota todos os 33 RxPDO no buffer pré-alocado compatível com ethercrab-wire.
        pack_rx_pdos(tx_commands, &mut self.wire_rx_scratch);

        // 2. Escreve saídas PDO nas imagens PDI primária (ordem direta) e secundária (ordem reversa).
        if let Some(group) = &self.primary.group {
            group.write_outputs_from_wire(self.primary.maindevice(), &self.wire_rx_scratch, false);
        }
        if let Some(group) = &self.secondary.group {
            group.write_outputs_from_wire(self.secondary.maindevice(), &self.wire_rx_scratch, true);
        }

        // 3. Executa TX/RX simultâneo em ambas as portas via EtherCrab (com leitura de DC).
        let primary_md = self.primary.maindevice();
        let secondary_md = self.secondary.maindevice();
        let primary_group = self.primary.group.as_ref();
        let secondary_group = self.secondary.group.as_ref();

        let (primary_res, secondary_res) = self.runtime.block_on(async {
            let p_fut = async {
                match primary_group {
                    Some(g) => g.exchange(primary_md).await,
                    None => Ok((0u16, None)),
                }
            };
            let s_fut = async {
                match secondary_group {
                    Some(g) => g.exchange(secondary_md).await,
                    None => Ok((0u16, None)),
                }
            };
            tokio::join!(p_fut, s_fut)
        });

        let mut served = [false; DOF_COUNT];

        let primary_metrics = match primary_res {
            Ok((wkc, dc_offset_ns)) => {
                let reachable = ((wkc / WKC_PER_SLAVE) as usize).min(DOF_COUNT);
                if let Some(g) = &self.primary.group {
                    g.read_inputs_to_wire(
                        primary_md,
                        &mut self.wire_tx_scratch,
                        &mut served,
                        false,
                        reachable,
                    );
                }
                PortExchangeMetrics {
                    wkc,
                    slaves_served: reachable,
                    dc_offset_ns,
                    link_ok: true,
                }
            }
            Err(_) => PortExchangeMetrics::default(),
        };

        let secondary_metrics = match secondary_res {
            Ok((wkc, dc_offset_ns)) => {
                let reachable = ((wkc / WKC_PER_SLAVE) as usize).min(DOF_COUNT);
                if let Some(g) = &self.secondary.group {
                    g.read_inputs_to_wire(
                        secondary_md,
                        &mut self.wire_tx_scratch,
                        &mut served,
                        true,
                        reachable,
                    );
                }
                PortExchangeMetrics {
                    wkc,
                    slaves_served: reachable,
                    dc_offset_ns,
                    link_ok: true,
                }
            }
            Err(_) => PortExchangeMetrics::default(),
        };

        // 4. Desempacota os 33 TxPDO recebidos para o buffer de feedback pré-alocado.
        unpack_tx_pdos(&self.wire_tx_scratch, rx_feedback);

        // 5. Reconcilia WKC e DC offset entre ambas as portas.
        let report =
            reconcile_dual_port_cycle(cycle_seq, primary_metrics, secondary_metrics, &served);
        self.last_health = report.health;
        report
    }

    fn execute_sdo(&mut self, request: &SdoRequest) -> SdoResponse {
        let ring_idx = request.address.joint.index();
        let primary_md = self.primary.maindevice();
        let secondary_md = self.secondary.maindevice();
        let primary_group = self.primary.group.as_ref();
        let secondary_group = self.secondary.group.as_ref();

        let result = self.runtime.block_on(async {
            if let Some(g) = primary_group {
                if ring_idx < g.len() {
                    if let Ok(val) = g
                        .execute_sdo_on_subdevice(primary_md, ring_idx, request)
                        .await
                    {
                        return Ok(val);
                    }
                }
            }
            if let Some(g) = secondary_group {
                let rev_idx = DOF_COUNT.saturating_sub(1).saturating_sub(ring_idx);
                if rev_idx < g.len() {
                    return g
                        .execute_sdo_on_subdevice(secondary_md, rev_idx, request)
                        .await;
                }
            }
            Err(SdoError::SlaveUnreachable)
        });

        SdoResponse {
            request_id: request.request_id,
            address: request.address,
            result,
        }
    }

    fn ring_health(&self) -> RingHealth {
        self.last_health
    }

    fn transport_mode(&self) -> TransportMode {
        TransportMode::Hardware
    }
}

/// Estado interno de um servo-drive CiA 402 virtual no simulador de anel em memória.
#[derive(Debug, Clone)]
struct VirtualCia402Drive {
    joint: JointId,
    state: Cia402State,
    position_rad: f32,
    velocity_rad_s: f32,
    torque_nm: f32,
    temperature_c: f32,
    error_code: u16,
    max_torque_param: u16,
    max_profile_velocity: u32,
    operational_al_state: bool,
}

impl VirtualCia402Drive {
    fn new(joint: JointId) -> Self {
        Self {
            joint,
            state: Cia402State::SwitchOnDisabled,
            position_rad: 0.0,
            velocity_rad_s: 0.0,
            torque_nm: 0.0,
            temperature_c: 29.0,
            error_code: 0,
            max_torque_param: 1000,
            max_profile_velocity: 6_000,
            operational_al_state: true,
        }
    }

    fn apply_rx_pdo(&mut self, rx: RxPdo, dt_s: f32) -> TxPdo {
        self.state = self.state.transition(rx.controlword);
        match self.state {
            Cia402State::OperationEnabled => {
                // Dinâmica de primeira ordem determinística para simulação de 1 kHz
                let pos_error = rx.target_position_rad - self.position_rad;
                let desired_vel = if rx.target_velocity_rad_s.abs() > 1e-4 {
                    rx.target_velocity_rad_s
                } else {
                    (pos_error * 20.0).clamp(-8.0, 8.0)
                };
                self.velocity_rad_s = self.velocity_rad_s * 0.7 + desired_vel * 0.3;
                self.position_rad += self.velocity_rad_s * dt_s;
                self.torque_nm = if rx.target_torque_nm.abs() > 1e-4 {
                    rx.target_torque_nm
                } else {
                    pos_error * 12.0
                };
                self.temperature_c =
                    (self.temperature_c + self.torque_nm.abs() * 0.0005 - 0.002).clamp(25.0, 95.0);
            }
            Cia402State::QuickStopActive => {
                // Desaceleração rápida controlada até repouso
                self.velocity_rad_s *= 0.2;
                self.position_rad += self.velocity_rad_s * dt_s;
                self.torque_nm = 0.0;
                self.temperature_c = (self.temperature_c - 0.01).clamp(25.0, 95.0);
            }
            _ => {
                // STO / desligado: torque zero imediato
                self.velocity_rad_s *= 0.5;
                self.torque_nm = 0.0;
                self.temperature_c = (self.temperature_c - 0.01).clamp(25.0, 95.0);
            }
        }

        TxPdo {
            statusword: self.state.to_statusword(),
            error_code: self.error_code,
            actual_position_rad: self.position_rad,
            actual_velocity_rad_s: self.velocity_rad_s,
            actual_torque_nm: self.torque_nm,
            temperature_c: self.temperature_c,
        }
    }
}

/// Simulador determinístico em memória de um anel redundante EtherCAT com 33 drives CiA 402.
///
/// Modela os 34 segmentos de cabo do anel físico:
/// - Segmento `0`: entre porta primária do mestre e escravo `0`
/// - Segmento `k` (`1..=32`): entre escravo `k-1` e escravo `k`
/// - Segmento `33`: entre escravo `32` e porta secundária do mestre
pub struct InMemoryRedundantRing {
    drives: [VirtualCia402Drive; DOF_COUNT],
    /// `true` indica cabo íntegro no segmento `0..=33`; `false` indica ruptura física.
    cable_intact: [bool; DOF_COUNT + 1],
    /// Buffers pré-alocados de serialização `ethercrab-wire` (zero alocação no laço RT).
    wire_rx_scratch: [u8; RX_PDO_BYTES * DOF_COUNT],
    wire_tx_scratch: [u8; TX_PDO_BYTES * DOF_COUNT],
    last_health: RingHealth,
    actuator_map: ActuatorMap,
}

impl Default for InMemoryRedundantRing {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryRedundantRing {
    /// Cria um anel redundante simulado com todos os 33 drives e 34 segmentos íntegros.
    pub fn new() -> Self {
        let drives = core::array::from_fn(|i| VirtualCia402Drive::new(JointId::ALL[i]));
        Self {
            drives,
            cable_intact: [true; DOF_COUNT + 1],
            wire_rx_scratch: [0u8; RX_PDO_BYTES * DOF_COUNT],
            wire_tx_scratch: [0u8; TX_PDO_BYTES * DOF_COUNT],
            last_health: RingHealth::Healthy,
            actuator_map: ActuatorMap::humanoid_33dof(),
        }
    }

    /// Injeta ruptura física de cabo em um segmento do anel (`0..=33`).
    ///
    /// - `segment = 0`: rompe o cabo entre a porta primária e o escravo 0.
    /// - `segment = k` (`1..=32`): rompe o cabo entre o escravo `k-1` e o escravo `k`.
    /// - `segment = 33`: rompe o cabo entre o escravo 32 e a porta secundária.
    pub fn inject_cable_break(&mut self, segment: usize) {
        if segment < self.cable_intact.len() {
            self.cable_intact[segment] = false;
        }
    }

    /// Restaura a integridade física de um segmento de cabo previamente rompido.
    pub fn repair_cable(&mut self, segment: usize) {
        if segment < self.cable_intact.len() {
            self.cable_intact[segment] = true;
        }
    }

    /// Restaura todos os segmentos de cabo do anel.
    pub fn repair_all_cables(&mut self) {
        self.cable_intact = [true; DOF_COUNT + 1];
    }

    /// Injeta sobreaquecimento em um escravo específico para testes de proteção térmica.
    pub fn inject_drive_temperature(&mut self, joint: JointId, temperature_c: f32) {
        self.drives[joint.index()].temperature_c = temperature_c;
    }

    /// Retorna se todos os 33 escravos permaneceram no estado AL `Operational`.
    pub fn all_drives_al_operational(&self) -> bool {
        self.drives.iter().all(|d| d.operational_al_state)
    }

    /// Calcula quais escravos são alcançáveis pela porta primária (sentido `0 -> 32`).
    fn primary_reachable_count(&self) -> usize {
        let mut count = 0;
        for &intact in self.cable_intact.iter().take(DOF_COUNT) {
            if !intact {
                break;
            }
            count += 1;
        }
        count
    }

    /// Calcula quantos escravos são alcançáveis pela porta secundária (sentido `32 -> 0`).
    fn secondary_reachable_count(&self) -> usize {
        let mut count = 0;
        for step in 0..DOF_COUNT {
            let segment = DOF_COUNT - step;
            if !self.cable_intact[segment] {
                break;
            }
            count += 1;
        }
        count
    }
}

impl RedundantRingTransport for InMemoryRedundantRing {
    fn exchange_pdo_ring(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> RingCycleReport {
        // 1. Empacota todos os 33 RxPDO no buffer pré-alocado compatível com ethercrab-wire.
        for (i, cmd) in tx_commands.iter().enumerate() {
            let start = i * RX_PDO_BYTES;
            cmd.pack_to_slice_unchecked(&mut self.wire_rx_scratch[start..start + RX_PDO_BYTES]);
        }

        let primary_count = self.primary_reachable_count();
        let secondary_count = self.secondary_reachable_count();
        let ring_closed = self.cable_intact.iter().all(|&ok| ok);

        let mut served = [false; DOF_COUNT];
        let mut primary_wkc: u16 = 0;
        let mut secondary_wkc: u16 = 0;
        let mut reconciled_wkc: u16 = 0;

        // 2. Transmissão simultânea na porta primária (escravos 0..primary_count).
        for i in 0..primary_count {
            let start = i * RX_PDO_BYTES;
            let cmd = RxPdo::unpack_from_slice(&self.wire_rx_scratch[start..start + RX_PDO_BYTES])
                .expect("quadro RxPdo pré-validado");
            let tx = self.drives[i].apply_rx_pdo(cmd, 0.001);
            let tx_start = i * TX_PDO_BYTES;
            tx.pack_to_slice_unchecked(
                &mut self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
            );
            rx_feedback[i] =
                TxPdo::unpack_from_slice(&self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES])
                    .expect("quadro TxPdo pré-validado");
            served[i] = true;
            primary_wkc = primary_wkc.saturating_add(WKC_PER_SLAVE);
            reconciled_wkc = reconciled_wkc.saturating_add(WKC_PER_SLAVE);
        }

        // 3. Transmissão simultânea na porta secundária (sentido reverso 32..=33-secondary_count).
        for step in 0..secondary_count {
            let slave_idx = DOF_COUNT - 1 - step;
            secondary_wkc = secondary_wkc.saturating_add(WKC_PER_SLAVE);
            if !served[slave_idx] {
                let start = slave_idx * RX_PDO_BYTES;
                let cmd =
                    RxPdo::unpack_from_slice(&self.wire_rx_scratch[start..start + RX_PDO_BYTES])
                        .expect("quadro RxPdo pré-validado");
                let tx = self.drives[slave_idx].apply_rx_pdo(cmd, 0.001);
                let tx_start = slave_idx * TX_PDO_BYTES;
                tx.pack_to_slice_unchecked(
                    &mut self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                );
                rx_feedback[slave_idx] = TxPdo::unpack_from_slice(
                    &self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                )
                .expect("quadro TxPdo pré-validado");
                served[slave_idx] = true;
                reconciled_wkc = reconciled_wkc.saturating_add(WKC_PER_SLAVE);
            }
        }

        // 4. Classificação da integridade do anel em um único ciclo.
        let health = if ring_closed && reconciled_wkc == EXPECTED_RING_WKC {
            RingHealth::Healthy
        } else if reconciled_wkc == EXPECTED_RING_WKC {
            let break_after = if primary_count == 0 {
                None
            } else {
                Some(primary_count - 1)
            };
            RingHealth::DegradedSingleBreak {
                break_after_slave: break_after,
                primary_wkc,
                secondary_wkc,
            }
        } else {
            for (idx, is_served) in served.iter().enumerate() {
                if !is_served {
                    self.drives[idx].operational_al_state = false;
                }
            }
            RingHealth::DoubleBreakFault {
                reconciled_wkc,
                expected_wkc: EXPECTED_RING_WKC,
            }
        };

        self.last_health = health;
        let bidirectional_active = !ring_closed && health.all_slaves_reachable();
        // Simula desvio determinístico de Distributed Clocks bem abaixo de 100 µs (100_000 ns).
        let dc_offset_ns = if bidirectional_active {
            1_850 + ((cycle_seq % 7) as i64) * 120
        } else {
            650 + ((cycle_seq % 5) as i64) * 80
        };

        RingCycleReport {
            cycle_seq,
            primary_wkc,
            secondary_wkc,
            reconciled_wkc,
            expected_wkc: EXPECTED_RING_WKC,
            health,
            bidirectional_active,
            dc_offset_ns,
        }
    }

    fn execute_sdo(&mut self, request: &SdoRequest) -> SdoResponse {
        let idx = request.address.joint.index();
        let primary_count = self.primary_reachable_count();
        let secondary_count = self.secondary_reachable_count();
        let reachable = idx < primary_count || idx >= DOF_COUNT.saturating_sub(secondary_count);

        if !reachable {
            return SdoResponse {
                request_id: request.request_id,
                address: request.address,
                result: Err(SdoError::SlaveUnreachable),
            };
        }

        let spec = *self.actuator_map.spec(request.address.joint);
        let drive = &mut self.drives[idx];
        let key = (request.address.index, request.address.subindex);

        let result = match (&request.operation, key) {
            (SdoOperation::Read, coe_index::ERROR_REGISTER) => {
                Ok(Some(SdoValue::U8(if drive.error_code == 0 {
                    0
                } else {
                    1
                })))
            }
            (SdoOperation::Read, coe_index::MANUFACTURER_DEVICE_NAME) => Ok(Some(SdoValue::Text(
                format!("ARKHE-CIA402-{}", drive.joint.name()),
            ))),
            (SdoOperation::Read, coe_index::STATUSWORD) => {
                Ok(Some(SdoValue::U16(drive.state.to_statusword())))
            }
            (SdoOperation::Read, coe_index::MAX_TORQUE) => {
                Ok(Some(SdoValue::U16(drive.max_torque_param)))
            }
            (SdoOperation::Write(SdoValue::U16(val)), coe_index::MAX_TORQUE) => {
                drive.max_torque_param = *val;
                Ok(None)
            }
            (SdoOperation::Read, coe_index::MAX_PROFILE_VELOCITY) => {
                Ok(Some(SdoValue::U32(drive.max_profile_velocity)))
            }
            (SdoOperation::Write(SdoValue::U32(val)), coe_index::MAX_PROFILE_VELOCITY) => {
                drive.max_profile_velocity = *val;
                Ok(None)
            }
            (SdoOperation::Read, coe_index::SOFTWARE_POSITION_LIMIT_MIN) => {
                Ok(Some(SdoValue::F32(spec.limits.min_position_rad)))
            }
            (SdoOperation::Read, coe_index::SOFTWARE_POSITION_LIMIT_MAX) => {
                Ok(Some(SdoValue::F32(spec.limits.max_position_rad)))
            }
            (SdoOperation::Read, coe_index::DRIVE_TEMPERATURE_C) => {
                Ok(Some(SdoValue::F32(drive.temperature_c)))
            }
            (
                SdoOperation::Write(_),
                coe_index::ERROR_REGISTER
                | coe_index::MANUFACTURER_DEVICE_NAME
                | coe_index::STATUSWORD
                | coe_index::DRIVE_TEMPERATURE_C,
            ) => Err(SdoError::ReadOnlyObject {
                index: request.address.index,
                subindex: request.address.subindex,
            }),
            _ => Err(SdoError::ObjectNotFound {
                index: request.address.index,
                subindex: request.address.subindex,
            }),
        };

        SdoResponse {
            request_id: request.request_id,
            address: SdoAddress {
                joint: request.address.joint,
                index: request.address.index,
                subindex: request.address.subindex,
            },
            result,
        }
    }

    fn ring_health(&self) -> RingHealth {
        self.last_health
    }

    fn transport_mode(&self) -> TransportMode {
        TransportMode::Simulation
    }
}
