//! Transporte determinístico de anéis redundantes EtherCAT baseado em `ethercrab 0.7.1`,
//! sem runtime `tokio` e sem slots estáticos `OnceLock`.
//!
//! Arquitetura de dois anéis redundantes independentes:
//! - `UpperBody`: 18 DOF (braços, cabeça e tronco), 2 interfaces Linux dedicadas (`primary`/`secondary`),
//!   WKC esperado `54` (`18 * 3`), `station_alias` `1..=18`.
//! - `LowerBody`: 15 DOF (pelve e pernas), 2 interfaces Linux dedicadas (`primary`/`secondary`),
//!   WKC esperado `45` (`15 * 3`), `station_alias` `19..=33`.
//!
//! Cada porta gerencia `PduStorage`, `MainDevice` e sua thread TX/RX via guarda RAII
//! [`OwnedEtherCrabPortResources`], garantindo liberação determinística em `Drop` e em
//! qualquer caminho de erro. O polling de PDO utiliza [`poll_pair_with_deadline`] com prazo
//! rígido configurável (`DEFAULT_PDU_TIMEOUT_US = 400 µs`).

use arkhe_ethercat_types::actuators::{ActuatorGroup, ActuatorMap, JointId, DOF_COUNT};
#[cfg(any(test, feature = "sim-test-only"))]
use arkhe_ethercat_types::actuators::{LOWER_DOF_COUNT, UPPER_DOF_COUNT};
#[cfg(any(test, feature = "sim-test-only"))]
use arkhe_ethercat_types::cia402::Cia402State;
use arkhe_ethercat_types::cia402::{RxPdo, TxPdo, RX_PDO_BYTES, TX_PDO_BYTES};
pub use arkhe_ethercat_types::ring::{
    reconcile_domain_ring_cycle, reconcile_dual_group_ring_cycle, reconcile_group_ring_cycle,
    reconcile_ring_cycle, DualRingCycleReport, DualRingTransport, GroupRingCycleReport, PortId,
    RedundantRingTransport, RingCycleReport, RingDomain, RingFaultEvent, RingHealth,
    StationAliasTable, TransportMode, DEFAULT_PDU_TIMEOUT_US, EXPECTED_LOWER_WKC,
    EXPECTED_RING_WKC, EXPECTED_UPPER_WKC, LOWER_RING_WKC, MAX_DOMAIN_DOFS, UPPER_RING_WKC,
    WKC_PER_SLAVE,
};
use arkhe_ethercat_types::sdo::{
    coe_index, SdoError, SdoOperation, SdoRequest, SdoResponse, SdoValue,
};
use ethercrab::std::{ethercat_now, tx_rx_task};
use ethercrab::subdevice_group::Op;
use ethercrab::{
    DefaultLock, MainDevice, MainDeviceConfig, PduStorage, RetryBehaviour, SubDeviceGroup,
    SubDeviceState, Timeouts,
};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Wake, Waker};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Limite de quadros simultâneos no `PduStorage` do EtherCrab por porta física.
const ETHERCRAB_MAX_FRAMES: usize = 32;
/// Capacidade máxima de dados de PDU por quadro Ethernet (padrão EtherCAT).
const ETHERCRAB_MAX_PDU_DATA: usize = PduStorage::element_size(1100);
/// Capacidade máxima de escravos por domínio físico (`UpperBody` 18 DOF / `LowerBody` 15 DOF).
const ETHERCRAB_MAX_SUBDEVICES: usize = 32;
/// Tamanho máximo de PDI por domínio físico em bytes (`32 * 32 = 1024`).
const ETHERCRAB_MAX_PDI: usize = 1024;

/// Contador atômico de `PduStorage` atualmente alocados (auditoria de desalocação RAII).
static ACTIVE_ETHERCRAB_STORAGES: AtomicUsize = AtomicUsize::new(0);

/// Retorna o número de `PduStorage` atualmente ativos em memória.
/// Deve retornar `0` após o descarte ou falha de inicialização de todas as instâncias.
pub fn active_ethercrab_storage_allocations() -> usize {
    ACTIVE_ETHERCRAB_STORAGES.load(Ordering::Acquire)
}

/// Configuração de hardware real para um anel redundante EtherCAT (2 interfaces Linux).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtherCrabHardwareConfig {
    /// Interface Ethernet Linux da porta primária (ex.: `"eth0"`).
    pub primary_interface: String,
    /// Interface Ethernet Linux da porta secundária (ex.: `"eth1"`).
    pub secondary_interface: String,
    /// Período do ciclo PDO em microssegundos (padrão: `1_000 µs` = 1 kHz).
    pub cycle_period_us: u64,
    /// Orçamento máximo de jitter em microssegundos (padrão: `100 µs`).
    pub max_jitter_us: u64,
    /// Prazo rígido de troca PDU em microssegundos (padrão: `400 µs`).
    pub pdu_timeout_us: u64,
}

impl EtherCrabHardwareConfig {
    /// Constrói a configuração nominal de 1 kHz com prazo de PDU de `400 µs`.
    pub fn default_1khz(
        primary_interface: impl Into<String>,
        secondary_interface: impl Into<String>,
    ) -> Self {
        Self {
            primary_interface: primary_interface.into(),
            secondary_interface: secondary_interface.into(),
            cycle_period_us: 1_000,
            max_jitter_us: 100,
            pdu_timeout_us: DEFAULT_PDU_TIMEOUT_US,
        }
    }

    fn ethercrab_timeouts(&self) -> Timeouts {
        Timeouts {
            state_transition: Duration::from_millis(2_000),
            pdu: Duration::from_micros(self.pdu_timeout_us.max(50)),
            eeprom: Duration::from_millis(50),
            wait_loop_delay: Duration::from_micros(25),
            mailbox_echo: Duration::from_millis(20),
            mailbox_response: Duration::from_millis(50),
        }
    }

    fn ethercrab_main_device_config(&self) -> MainDeviceConfig {
        MainDeviceConfig {
            dc_static_sync_iterations: 100,
            retry_behaviour: RetryBehaviour::None,
        }
    }
}

/// Configuração completa para dois anéis redundantes independentes (`UpperBody` + `LowerBody`, 4 interfaces).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtherCrabDualRingConfig {
    /// Configuração do anel superior (`UpperBody`, 18 DOF).
    pub upper: EtherCrabHardwareConfig,
    /// Configuração do anel inferior (`LowerBody`, 15 DOF).
    pub lower: EtherCrabHardwareConfig,
}

impl EtherCrabDualRingConfig {
    /// Constrói a configuração nominal de 1 kHz para 4 interfaces Linux distintas.
    pub fn default_1khz(
        upper_primary: impl Into<String>,
        upper_secondary: impl Into<String>,
        lower_primary: impl Into<String>,
        lower_secondary: impl Into<String>,
    ) -> Self {
        Self {
            upper: EtherCrabHardwareConfig::default_1khz(upper_primary, upper_secondary),
            lower: EtherCrabHardwareConfig::default_1khz(lower_primary, lower_secondary),
        }
    }
}

/// Erros explícitos na inicialização ou validação do transporte real `ethercrab`.
#[derive(Debug, Error)]
pub enum EtherCrabTransportError {
    #[error("configuração de interface EtherCAT inválida: {0}")]
    InvalidInterface(String),
    #[error("falha ao vincular interface Ethernet '{interface}': {source}")]
    InterfaceBind {
        interface: String,
        #[source]
        source: std::io::Error,
    },
    #[error("falha ao inicializar thread de E/S EtherCAT: {0}")]
    RuntimeInit(#[source] std::io::Error),
    #[error("falha ao inicializar mestre EtherCrab na interface '{interface}': {message}")]
    EtherCrabInit { interface: String, message: String },
    #[error("station_alias inválido no domínio {domain:?} (slot {slot}, alias {alias}): {reason}")]
    InvalidStationAlias {
        domain: RingDomain,
        slot: usize,
        alias: u16,
        reason: String,
    },
}

/// Valida a tabela de `station_alias` descoberta na transição `PreOp -> SafeOp` para um domínio.
///
/// Regras fail-closed:
/// - `alias == 0` é sempre rejeitado (nenhum escravo sem `station_alias` gravado em EEPROM é aceito).
/// - Aliases duplicados no mesmo domínio são rejeitados.
/// - Aliases pertencentes ao domínio oposto ou desconhecidos são rejeitados.
/// - O total de escravos descobertos não pode exceder o limite de slots do domínio.
pub fn validate_domain_station_aliases(
    domain: RingDomain,
    discovered_aliases: &[u16],
    actuator_map: &ActuatorMap,
) -> Result<Vec<Option<JointId>>, EtherCrabTransportError> {
    if discovered_aliases.len() > ETHERCRAB_MAX_SUBDEVICES {
        return Err(EtherCrabTransportError::InvalidStationAlias {
            domain,
            slot: discovered_aliases.len(),
            alias: 0,
            reason: format!(
                "quantidade de escravos ({}) excede limite máximo de slots ({})",
                discovered_aliases.len(),
                ETHERCRAB_MAX_SUBDEVICES
            ),
        });
    }

    let expected_group = match domain {
        RingDomain::UpperBody => ActuatorGroup::UpperBody,
        RingDomain::LowerBody => ActuatorGroup::LowerBody,
    };
    let alias_table = StationAliasTable::from_actuator_map(actuator_map);
    let mut seen_aliases = Vec::with_capacity(discovered_aliases.len());
    let mut resolved = Vec::with_capacity(discovered_aliases.len());

    for (slot, &alias) in discovered_aliases.iter().enumerate() {
        if alias == 0 {
            return Err(EtherCrabTransportError::InvalidStationAlias {
                domain,
                slot,
                alias,
                reason: "station_alias zero não é permitido (EEPROM não configurada)".into(),
            });
        }
        if seen_aliases.contains(&alias) {
            return Err(EtherCrabTransportError::InvalidStationAlias {
                domain,
                slot,
                alias,
                reason: "station_alias duplicado no mesmo domínio".into(),
            });
        }
        let Some(joint) = alias_table.resolve_for_group(alias, expected_group) else {
            return Err(EtherCrabTransportError::InvalidStationAlias {
                domain,
                slot,
                alias,
                reason: format!("station_alias fora do domínio {domain:?}"),
            });
        };
        seen_aliases.push(alias);
        resolved.push(Some(joint));
    }

    Ok(resolved)
}

fn noop_raw_waker() -> RawWaker {
    fn no_op(_: *const ()) {}
    fn clone(_: *const ()) -> RawWaker {
        noop_raw_waker()
    }
    const VTABLE: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
    RawWaker::new(std::ptr::null(), &VTABLE)
}

/// Executa polling determinístico de uma `Future` até completar ou expirar o prazo,
/// sem `tokio::runtime::Runtime` e sem alocações no heap.
fn poll_with_deadline<F: Future>(fut: F, deadline: Duration, spin: bool) -> Option<F::Output> {
    let waker = unsafe { Waker::from_raw(noop_raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = pin!(fut);
    let start = Instant::now();

    loop {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return Some(out);
        }
        if start.elapsed() >= deadline {
            return None;
        }
        if spin {
            std::hint::spin_loop();
        } else {
            thread::sleep(Duration::from_micros(50));
        }
    }
}

/// Executa polling determinístico simultâneo de duas `Future`s (portas primária e secundária)
/// com prazo rígido de PDU (padrão `400 µs`), sem `tokio` e sem alocações no heap.
fn poll_pair_with_deadline<F1: Future, F2: Future>(
    f1: F1,
    f2: F2,
    deadline: Duration,
) -> (Option<F1::Output>, Option<F2::Output>) {
    let waker = unsafe { Waker::from_raw(noop_raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    let mut f1 = pin!(f1);
    let mut f2 = pin!(f2);
    let mut out1: Option<F1::Output> = None;
    let mut out2: Option<F2::Output> = None;
    let start = Instant::now();

    loop {
        if out1.is_none() {
            if let Poll::Ready(val) = f1.as_mut().poll(&mut cx) {
                out1 = Some(val);
            }
        }
        if out2.is_none() {
            if let Poll::Ready(val) = f2.as_mut().poll(&mut cx) {
                out2 = Some(val);
            }
        }
        if out1.is_some() && out2.is_some() {
            return (out1, out2);
        }
        if start.elapsed() >= deadline {
            return (out1, out2);
        }
        std::hint::spin_loop();
    }
}

struct ThreadParkWaker(Thread);

impl Wake for ThreadParkWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Guarda RAII para garantir liberação de `PduStorage`, `MainDevice` e thread TX/RX
/// tanto em `Drop` normal quanto em qualquer caminho de erro durante `init_port`.
struct OwnedEtherCrabPortResources {
    storage_ptr: *mut PduStorage<ETHERCRAB_MAX_FRAMES, ETHERCRAB_MAX_PDU_DATA>,
    maindevice_ptr: Option<*mut MainDevice<'static>>,
    tx_rx_stop: Arc<AtomicBool>,
    tx_rx_thread: Option<JoinHandle<()>>,
}

// SAFETY: Os ponteiros brutos `storage_ptr` e `maindevice_ptr` têm propriedade exclusiva
// desta estrutura e seus tipos internos (`PduStorage` e `MainDevice`) são `Send`.
unsafe impl Send for OwnedEtherCrabPortResources {}

impl OwnedEtherCrabPortResources {
    fn new_storage() -> Self {
        let storage_ptr = Box::into_raw(Box::new(PduStorage::<
            ETHERCRAB_MAX_FRAMES,
            ETHERCRAB_MAX_PDU_DATA,
        >::new()));
        ACTIVE_ETHERCRAB_STORAGES.fetch_add(1, Ordering::AcqRel);
        Self {
            storage_ptr,
            maindevice_ptr: None,
            tx_rx_stop: Arc::new(AtomicBool::new(false)),
            tx_rx_thread: None,
        }
    }

    /// SAFETY: O ciclo de vida da referência estática é encerrado antes da desalocação
    /// em `Drop`, que para e aguarda a thread TX/RX e libera `MainDevice` antes de `PduStorage`.
    unsafe fn storage_static_ref(
        &self,
    ) -> &'static PduStorage<ETHERCRAB_MAX_FRAMES, ETHERCRAB_MAX_PDU_DATA> {
        &*self.storage_ptr
    }

    fn set_maindevice(&mut self, maindevice: MainDevice<'static>) -> &'static MainDevice<'static> {
        let ptr = Box::into_raw(Box::new(maindevice));
        self.maindevice_ptr = Some(ptr);
        // SAFETY: Válido enquanto `self` existir; liberado somente em `Drop` após
        // encerrar a thread TX/RX e o `SubDeviceGroup`.
        unsafe { &*ptr }
    }

    fn maindevice(&self) -> &'static MainDevice<'static> {
        let ptr = self
            .maindevice_ptr
            .expect("MainDevice deve estar inicializado antes do uso");
        // SAFETY: `self` mantém `maindevice_ptr` válido até `Drop`.
        unsafe { &*ptr }
    }
}

impl Drop for OwnedEtherCrabPortResources {
    fn drop(&mut self) {
        // 1. Sinaliza parada e aguarda a thread TX/RX encerrar e descartar `PduTx`/`PduRx`.
        self.tx_rx_stop.store(true, Ordering::Release);
        if let Some(handle) = self.tx_rx_thread.take() {
            handle.thread().unpark();
            let _ = handle.join();
        }
        // 2. Libera `MainDevice` e seu `PduLoop` antes de desalocar `PduStorage`.
        if let Some(md_ptr) = self.maindevice_ptr.take() {
            unsafe {
                let md = Box::from_raw(md_ptr);
                let _pdu_loop = md.release_all();
            }
        }
        // 3. Desaloca o `PduStorage` e atualiza o contador de auditoria de memória.
        unsafe {
            drop(Box::from_raw(self.storage_ptr));
        }
        ACTIVE_ETHERCRAB_STORAGES.fetch_sub(1, Ordering::AcqRel);
    }
}

struct EtherCrabPort {
    interface: String,
    group: Option<SubDeviceGroup<ETHERCRAB_MAX_SUBDEVICES, ETHERCRAB_MAX_PDI, DefaultLock, Op>>,
    slot_to_local_joint: [Option<usize>; ETHERCRAB_MAX_SUBDEVICES],
    local_joint_to_slot: [Option<usize>; MAX_DOMAIN_DOFS],
    resources: OwnedEtherCrabPortResources,
}

impl Drop for EtherCrabPort {
    fn drop(&mut self) {
        // Garante descarte do `SubDeviceGroup` antes de `resources` liberar `MainDevice` e `PduStorage`.
        let _ = self.group.take();
    }
}

/// Transporte real de um anel redundante EtherCAT baseado em `ethercrab 0.7.1`,
/// operando duas interfaces Ethernet Linux com laços TX/RX em threads dedicadas
/// (sem runtime assíncrono e com desalocação determinística em `Drop`), endereçamento
/// validado por `station_alias` em `PreOp -> SafeOp` e polling determinístico com prazo de `400 µs`.
pub struct EtherCrabRedundantRing {
    domain: RingDomain,
    config: EtherCrabHardwareConfig,
    primary: EtherCrabPort,
    secondary: EtherCrabPort,
    wire_rx_scratch: [u8; RX_PDO_BYTES * MAX_DOMAIN_DOFS],
    wire_tx_scratch: [u8; TX_PDO_BYTES * MAX_DOMAIN_DOFS],
    last_health: RingHealth,
    last_dc_system_time_ns: Option<u64>,
}

impl EtherCrabRedundantRing {
    /// Inicializa o mestre EtherCrab para o domínio padrão (`RingDomain::UpperBody`).
    pub fn connect(config: EtherCrabHardwareConfig) -> Result<Self, EtherCrabTransportError> {
        Self::connect_domain(RingDomain::UpperBody, config)
    }

    /// Inicializa o mestre EtherCrab para um domínio específico (`UpperBody` 18 DOF ou
    /// `LowerBody` 15 DOF), validando `station_alias` na transição `PreOp -> SafeOp`.
    pub fn connect_domain(
        domain: RingDomain,
        config: EtherCrabHardwareConfig,
    ) -> Result<Self, EtherCrabTransportError> {
        if config.primary_interface.trim().is_empty() {
            return Err(EtherCrabTransportError::InvalidInterface(
                "interface primária não pode ser vazia".into(),
            ));
        }
        if config.secondary_interface.trim().is_empty() {
            return Err(EtherCrabTransportError::InvalidInterface(
                "interface secundária não pode ser vazia".into(),
            ));
        }
        if config.primary_interface == config.secondary_interface {
            return Err(EtherCrabTransportError::InvalidInterface(format!(
                "interfaces primária e secundária devem ser distintas ('{}')",
                config.primary_interface
            )));
        }

        let primary = Self::init_port(domain, &config.primary_interface, &config)?;
        let secondary = Self::init_port(domain, &config.secondary_interface, &config)?;

        Ok(Self {
            domain,
            config,
            primary,
            secondary,
            wire_rx_scratch: [0u8; RX_PDO_BYTES * MAX_DOMAIN_DOFS],
            wire_tx_scratch: [0u8; TX_PDO_BYTES * MAX_DOMAIN_DOFS],
            last_health: RingHealth::Healthy,
            last_dc_system_time_ns: None,
        })
    }

    fn init_port(
        domain: RingDomain,
        interface: &str,
        config: &EtherCrabHardwareConfig,
    ) -> Result<EtherCrabPort, EtherCrabTransportError> {
        let mut resources = OwnedEtherCrabPortResources::new_storage();
        let (tx, rx, pdu_loop) = unsafe { resources.storage_static_ref() }
            .try_split()
            .map_err(|_| EtherCrabTransportError::EtherCrabInit {
                interface: interface.to_string(),
                message: "falha ao particionar PduStorage".into(),
            })?;

        let tx_rx_future = tx_rx_task(interface, tx, rx).map_err(|source| {
            EtherCrabTransportError::InterfaceBind {
                interface: interface.to_string(),
                source,
            }
        })?;

        let stop_flag = Arc::clone(&resources.tx_rx_stop);
        let thread_name = format!("arkhe-ec-io-{interface}");
        let tx_rx_thread = thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let waker = Waker::from(Arc::new(ThreadParkWaker(thread::current())));
                let mut cx = Context::from_waker(&waker);
                let mut fut = pin!(tx_rx_future);
                while !stop_flag.load(Ordering::Acquire) {
                    if fut.as_mut().poll(&mut cx).is_ready() {
                        break;
                    }
                    thread::park_timeout(Duration::from_micros(200));
                }
            })
            .map_err(EtherCrabTransportError::RuntimeInit)?;
        resources.tx_rx_thread = Some(tx_rx_thread);

        let maindevice = resources.set_maindevice(MainDevice::new(
            pdu_loop,
            config.ethercrab_timeouts(),
            config.ethercrab_main_device_config(),
        ));

        let init_deadline = Duration::from_millis(5_000);
        let pre_op = poll_with_deadline(
            maindevice
                .init_single_group::<ETHERCRAB_MAX_SUBDEVICES, ETHERCRAB_MAX_PDI>(ethercat_now),
            init_deadline,
            false,
        )
        .ok_or_else(|| EtherCrabTransportError::EtherCrabInit {
            interface: interface.to_string(),
            message: "timeout ao inicializar grupo EtherCAT (PreOp)".into(),
        })?
        .map_err(|err| EtherCrabTransportError::EtherCrabInit {
            interface: interface.to_string(),
            message: format!("init_single_group falhou: {err:?}"),
        })?;

        // Transição explícita PreOp -> SafeOp com validação obrigatória de `station_alias` (EEPROM).
        let safe_op = poll_with_deadline(pre_op.into_safe_op(maindevice), init_deadline, false)
            .ok_or_else(|| EtherCrabTransportError::EtherCrabInit {
                interface: interface.to_string(),
                message: "timeout na transição PreOp -> SafeOp".into(),
            })?
            .map_err(|err| EtherCrabTransportError::EtherCrabInit {
                interface: interface.to_string(),
                message: format!("transição PreOp -> SafeOp falhou: {err:?}"),
            })?;

        let discovered_aliases: Vec<u16> = safe_op
            .iter(maindevice)
            .map(|sd| sd.alias_address())
            .collect();
        let actuator_map = ActuatorMap::humanoid_33dof();
        let validated_slots =
            validate_domain_station_aliases(domain, &discovered_aliases, &actuator_map)?;

        let mut slot_to_local_joint = [None; ETHERCRAB_MAX_SUBDEVICES];
        let mut local_joint_to_slot = [None; MAX_DOMAIN_DOFS];
        let global_offset = domain.global_offset();
        for (slot, joint_opt) in validated_slots.into_iter().enumerate() {
            if let Some(joint) = joint_opt {
                let local_idx = joint.index().saturating_sub(global_offset);
                if slot < ETHERCRAB_MAX_SUBDEVICES && local_idx < MAX_DOMAIN_DOFS {
                    slot_to_local_joint[slot] = Some(local_idx);
                    local_joint_to_slot[local_idx] = Some(slot);
                }
            }
        }

        let group = poll_with_deadline(safe_op.into_op(maindevice), init_deadline, false)
            .ok_or_else(|| EtherCrabTransportError::EtherCrabInit {
                interface: interface.to_string(),
                message: "timeout na transição SafeOp -> Operational".into(),
            })?
            .map_err(|err| EtherCrabTransportError::EtherCrabInit {
                interface: interface.to_string(),
                message: format!("transição SafeOp -> Operational falhou: {err:?}"),
            })?;

        Ok(EtherCrabPort {
            interface: interface.to_string(),
            group: Some(group),
            slot_to_local_joint,
            local_joint_to_slot,
            resources,
        })
    }

    /// Domínio físico atendido por este anel (`UpperBody` ou `LowerBody`).
    pub fn domain(&self) -> RingDomain {
        self.domain
    }

    /// Configuração de hardware associada a este transporte.
    pub fn config(&self) -> &EtherCrabHardwareConfig {
        &self.config
    }

    /// Nomes das interfaces Linux vinculadas `(primária, secundária)`.
    pub fn interfaces(&self) -> (&str, &str) {
        (&self.primary.interface, &self.secondary.interface)
    }

    /// Executa a troca síncrona PDO para o domínio deste anel usando o mapa de `station_alias`
    /// validado em `PreOp -> SafeOp` e prazo determinístico de PDU (`pdu_timeout_us`, padrão `400 µs`).
    pub fn exchange_domain_ring(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo],
        rx_feedback: &mut [TxPdo],
    ) -> RingCycleReport {
        let dof_count = self.domain.dof_count();
        debug_assert_eq!(tx_commands.len(), dof_count);
        debug_assert_eq!(rx_feedback.len(), dof_count);

        // 1. Empacota os RxPDO do domínio no buffer pré-alocado sem alocações no heap.
        for (local_idx, cmd) in tx_commands.iter().enumerate().take(dof_count) {
            let start = local_idx * RX_PDO_BYTES;
            cmd.pack_to_slice_unchecked(&mut self.wire_rx_scratch[start..start + RX_PDO_BYTES]);
        }

        let Some(primary_group) = self.primary.group.as_ref() else {
            let report = reconcile_domain_ring_cycle(self.domain, cycle_seq, 0, 0, 0, 0, 0, 0);
            self.last_health = report.health;
            return report;
        };
        let Some(secondary_group) = self.secondary.group.as_ref() else {
            let report = reconcile_domain_ring_cycle(self.domain, cycle_seq, 0, 0, 0, 0, 0, 0);
            self.last_health = report.health;
            return report;
        };
        let primary_md = self.primary.resources.maindevice();
        let secondary_md = self.secondary.resources.maindevice();

        // 2. Escreve saídas PDI na porta primária usando exclusivamente `station_alias`.
        for (slot, subdevice) in primary_group.iter(primary_md).enumerate() {
            let Some(local_idx) = self
                .primary
                .slot_to_local_joint
                .get(slot)
                .copied()
                .flatten()
            else {
                continue;
            };
            let mut outputs = subdevice.outputs_raw_mut();
            let start = local_idx * RX_PDO_BYTES;
            let copy_len = outputs.len().min(RX_PDO_BYTES);
            outputs[..copy_len].copy_from_slice(&self.wire_rx_scratch[start..start + copy_len]);
        }

        // 3. Escreve saídas PDI na porta secundária usando exclusivamente `station_alias`.
        for (slot, subdevice) in secondary_group.iter(secondary_md).enumerate() {
            let Some(local_idx) = self
                .secondary
                .slot_to_local_joint
                .get(slot)
                .copied()
                .flatten()
            else {
                continue;
            };
            let mut outputs = subdevice.outputs_raw_mut();
            let start = local_idx * RX_PDO_BYTES;
            let copy_len = outputs.len().min(RX_PDO_BYTES);
            outputs[..copy_len].copy_from_slice(&self.wire_rx_scratch[start..start + copy_len]);
        }

        // 4. Polling determinístico simultâneo com prazo rígido de PDU (padrão 400 µs).
        let pdu_deadline = Duration::from_micros(self.config.pdu_timeout_us.max(50));
        let (primary_poll, secondary_poll) = poll_pair_with_deadline(
            primary_group.tx_rx_sync_system_time(primary_md),
            secondary_group.tx_rx_sync_system_time(secondary_md),
            pdu_deadline,
        );

        let mut served = [false; MAX_DOMAIN_DOFS];
        let mut primary_served_count = 0usize;
        let mut primary_wkc = 0u16;
        let mut secondary_wkc = 0u16;
        let mut measured_dc_time: Option<u64> = None;

        // 5. Decodifica TxPDO reais dos escravos alcançáveis pela porta primária (por `station_alias`).
        if let Some(Ok(ref resp)) = primary_poll {
            primary_wkc = resp.working_counter;
            measured_dc_time = resp.extra;
            for (slot, subdevice) in primary_group.iter(primary_md).enumerate() {
                let Some(local_idx) = self
                    .primary
                    .slot_to_local_joint
                    .get(slot)
                    .copied()
                    .flatten()
                else {
                    continue;
                };
                if local_idx >= dof_count {
                    continue;
                }
                let is_op = resp
                    .subdevice_states
                    .get(slot)
                    .is_some_and(|s| *s == SubDeviceState::Op);
                if !is_op {
                    continue;
                }
                let inputs = subdevice.inputs_raw();
                if inputs.len() >= TX_PDO_BYTES {
                    let tx_start = local_idx * TX_PDO_BYTES;
                    self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES]
                        .copy_from_slice(&inputs[..TX_PDO_BYTES]);
                    if let Ok(decoded) = TxPdo::unpack_from_slice(
                        &self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                    ) {
                        rx_feedback[local_idx] = decoded;
                        served[local_idx] = true;
                        primary_served_count += 1;
                    }
                }
            }
        }

        // 6. Reconcilia no mesmo ciclo os escravos faltantes pela porta secundária (por `station_alias`).
        if let Some(Ok(ref resp)) = secondary_poll {
            secondary_wkc = resp.working_counter;
            if measured_dc_time.is_none() {
                measured_dc_time = resp.extra;
            }
            for (slot, subdevice) in secondary_group.iter(secondary_md).enumerate() {
                let Some(local_idx) = self
                    .secondary
                    .slot_to_local_joint
                    .get(slot)
                    .copied()
                    .flatten()
                else {
                    continue;
                };
                if local_idx >= dof_count || served[local_idx] {
                    continue;
                }
                let is_op = resp
                    .subdevice_states
                    .get(slot)
                    .is_some_and(|s| *s == SubDeviceState::Op);
                if !is_op {
                    continue;
                }
                let inputs = subdevice.inputs_raw();
                if inputs.len() >= TX_PDO_BYTES {
                    let tx_start = local_idx * TX_PDO_BYTES;
                    self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES]
                        .copy_from_slice(&inputs[..TX_PDO_BYTES]);
                    if let Ok(decoded) = TxPdo::unpack_from_slice(
                        &self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                    ) {
                        rx_feedback[local_idx] = decoded;
                        served[local_idx] = true;
                    }
                }
            }
        }

        let timed_out_ports = u8::from(primary_poll.is_none()) + u8::from(secondary_poll.is_none());
        let served_count = served[..dof_count].iter().filter(|&&ok| ok).count();
        let dc_offset_ns = self.compute_measured_dc_offset_ns(measured_dc_time);
        let report = reconcile_domain_ring_cycle(
            self.domain,
            cycle_seq,
            primary_wkc,
            secondary_wkc,
            served_count,
            primary_served_count,
            dc_offset_ns,
            timed_out_ports,
        );
        self.last_health = report.health;
        report
    }

    fn execute_domain_sdo(&mut self, request: &SdoRequest) -> SdoResponse {
        if RingDomain::for_joint(request.address.joint) != self.domain {
            return SdoResponse {
                request_id: request.request_id,
                address: request.address,
                result: Err(SdoError::SlaveUnreachable),
            };
        }
        let local_idx = request
            .address
            .joint
            .index()
            .saturating_sub(self.domain.global_offset());
        let index = request.address.index;
        let subindex = request.address.subindex;

        let primary_md = self.primary.resources.maindevice();
        let secondary_md = self.secondary.resources.maindevice();

        let subdevice_opt = self
            .primary
            .local_joint_to_slot
            .get(local_idx)
            .copied()
            .flatten()
            .and_then(|slot| {
                self.primary
                    .group
                    .as_ref()
                    .and_then(|g| g.subdevice(primary_md, slot).ok())
            })
            .or_else(|| {
                self.secondary
                    .local_joint_to_slot
                    .get(local_idx)
                    .copied()
                    .flatten()
                    .and_then(|slot| {
                        self.secondary
                            .group
                            .as_ref()
                            .and_then(|g| g.subdevice(secondary_md, slot).ok())
                    })
            });

        let Some(subdevice) = subdevice_opt else {
            return SdoResponse {
                request_id: request.request_id,
                address: request.address,
                result: Err(SdoError::SlaveUnreachable),
            };
        };

        let sdo_deadline = Duration::from_millis(50);
        let result = poll_with_deadline(
            async {
                match &request.operation {
                    SdoOperation::Read => match (index, subindex) {
                        coe_index::ERROR_REGISTER => subdevice
                            .sdo_read::<u8>(index, subindex)
                            .await
                            .map(|v| Some(SdoValue::U8(v)))
                            .map_err(|_| SdoError::SlaveUnreachable),
                        coe_index::STATUSWORD | coe_index::MAX_TORQUE => subdevice
                            .sdo_read::<u16>(index, subindex)
                            .await
                            .map(|v| Some(SdoValue::U16(v)))
                            .map_err(|_| SdoError::SlaveUnreachable),
                        coe_index::MAX_PROFILE_VELOCITY => subdevice
                            .sdo_read::<u32>(index, subindex)
                            .await
                            .map(|v| Some(SdoValue::U32(v)))
                            .map_err(|_| SdoError::SlaveUnreachable),
                        coe_index::SOFTWARE_POSITION_LIMIT_MIN
                        | coe_index::SOFTWARE_POSITION_LIMIT_MAX
                        | coe_index::DRIVE_TEMPERATURE_C => subdevice
                            .sdo_read::<f32>(index, subindex)
                            .await
                            .map(|v| Some(SdoValue::F32(v)))
                            .map_err(|_| SdoError::SlaveUnreachable),
                        _ => Err(SdoError::ObjectNotFound { index, subindex }),
                    },
                    SdoOperation::Write(val) => match val {
                        SdoValue::U8(v) => subdevice
                            .sdo_write(index, subindex, *v)
                            .await
                            .map(|()| None)
                            .map_err(|_| SdoError::SlaveUnreachable),
                        SdoValue::I8(v) => subdevice
                            .sdo_write(index, subindex, *v)
                            .await
                            .map(|()| None)
                            .map_err(|_| SdoError::SlaveUnreachable),
                        SdoValue::U16(v) => subdevice
                            .sdo_write(index, subindex, *v)
                            .await
                            .map(|()| None)
                            .map_err(|_| SdoError::SlaveUnreachable),
                        SdoValue::U32(v) => subdevice
                            .sdo_write(index, subindex, *v)
                            .await
                            .map(|()| None)
                            .map_err(|_| SdoError::SlaveUnreachable),
                        SdoValue::I32(v) => subdevice
                            .sdo_write(index, subindex, *v)
                            .await
                            .map(|()| None)
                            .map_err(|_| SdoError::SlaveUnreachable),
                        SdoValue::F32(v) => subdevice
                            .sdo_write(index, subindex, *v)
                            .await
                            .map(|()| None)
                            .map_err(|_| SdoError::SlaveUnreachable),
                        SdoValue::Text(_) => Err(SdoError::ReadOnlyObject { index, subindex }),
                    },
                }
            },
            sdo_deadline,
            false,
        )
        .unwrap_or(Err(SdoError::SlaveUnreachable));

        SdoResponse {
            request_id: request.request_id,
            address: request.address,
            result,
        }
    }

    fn compute_measured_dc_offset_ns(&mut self, dc_system_time: Option<u64>) -> i64 {
        let Some(current_dc) = dc_system_time else {
            return 0;
        };
        let expected_period_ns = (self.config.cycle_period_us.saturating_mul(1_000)) as i64;
        let offset = if let Some(prev_dc) = self.last_dc_system_time_ns {
            let actual_delta = current_dc.wrapping_sub(prev_dc) as i64;
            actual_delta.saturating_sub(expected_period_ns)
        } else {
            (current_dc as i64).saturating_sub(ethercat_now() as i64)
        };
        self.last_dc_system_time_ns = Some(current_dc);
        offset
    }
}

impl RedundantRingTransport for EtherCrabRedundantRing {
    fn exchange_pdo_ring(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> RingCycleReport {
        let offset = self.domain.global_offset();
        let len = self.domain.dof_count();
        self.exchange_domain_ring(
            cycle_seq,
            &tx_commands[offset..offset + len],
            &mut rx_feedback[offset..offset + len],
        )
    }

    fn execute_sdo(&mut self, request: &SdoRequest) -> SdoResponse {
        self.execute_domain_sdo(request)
    }

    fn ring_health(&self) -> RingHealth {
        self.last_health
    }

    fn transport_mode(&self) -> TransportMode {
        TransportMode::EtherCrabHardware
    }
}

/// Transporte real de dois anéis redundantes independentes (`UpperBody` 18 DOF +
/// `LowerBody` 15 DOF), utilizando 4 interfaces Ethernet Linux dedicadas e
/// gerenciamento RAII de `PduStorage` e `MainDevice` com liberação determinística em `Drop`.
pub struct EtherCrabDualRing {
    config: EtherCrabDualRingConfig,
    upper: EtherCrabRedundantRing,
    lower: EtherCrabRedundantRing,
    last_health: RingHealth,
}

impl EtherCrabDualRing {
    /// Conecta os dois anéis redundantes independentes (`UpperBody` e `LowerBody`),
    /// exigindo 4 interfaces Ethernet válidas e distintas entre si.
    pub fn connect(config: EtherCrabDualRingConfig) -> Result<Self, EtherCrabTransportError> {
        let ifaces = [
            config.upper.primary_interface.as_str(),
            config.upper.secondary_interface.as_str(),
            config.lower.primary_interface.as_str(),
            config.lower.secondary_interface.as_str(),
        ];
        for iface in ifaces {
            if iface.trim().is_empty() {
                return Err(EtherCrabTransportError::InvalidInterface(
                    "todas as 4 interfaces do anel duplo devem ser não vazias".into(),
                ));
            }
        }
        for i in 0..ifaces.len() {
            for j in (i + 1)..ifaces.len() {
                if ifaces[i] == ifaces[j] {
                    return Err(EtherCrabTransportError::InvalidInterface(format!(
                        "interfaces do anel duplo devem ser distintas entre si ('{}' duplicada)",
                        ifaces[i]
                    )));
                }
            }
        }

        let upper =
            EtherCrabRedundantRing::connect_domain(RingDomain::UpperBody, config.upper.clone())?;
        let lower =
            EtherCrabRedundantRing::connect_domain(RingDomain::LowerBody, config.lower.clone())?;

        Ok(Self {
            config,
            upper,
            lower,
            last_health: RingHealth::Healthy,
        })
    }

    /// Configuração completa dos 2 anéis (4 interfaces).
    pub fn config(&self) -> &EtherCrabDualRingConfig {
        &self.config
    }

    /// Referência ao anel superior (`UpperBody`, 18 DOF).
    pub fn upper(&self) -> &EtherCrabRedundantRing {
        &self.upper
    }

    /// Referência ao anel inferior (`LowerBody`, 15 DOF).
    pub fn lower(&self) -> &EtherCrabRedundantRing {
        &self.lower
    }
}

impl DualRingTransport for EtherCrabDualRing {
    fn exchange_domain_pdo(
        &mut self,
        domain: RingDomain,
        cycle_seq: u64,
        tx_commands: &[RxPdo],
        rx_feedback: &mut [TxPdo],
    ) -> RingCycleReport {
        match domain {
            RingDomain::UpperBody => {
                self.upper
                    .exchange_domain_ring(cycle_seq, tx_commands, rx_feedback)
            }
            RingDomain::LowerBody => {
                self.lower
                    .exchange_domain_ring(cycle_seq, tx_commands, rx_feedback)
            }
        }
    }

    fn domain_health(&self, domain: RingDomain) -> RingHealth {
        match domain {
            RingDomain::UpperBody => self.upper.ring_health(),
            RingDomain::LowerBody => self.lower.ring_health(),
        }
    }
}

impl RedundantRingTransport for EtherCrabDualRing {
    fn exchange_pdo_ring(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> RingCycleReport {
        let dual = self.exchange_dual_ring(cycle_seq, tx_commands, rx_feedback);
        let aggregate = dual.aggregate();
        self.last_health = aggregate.health;
        aggregate
    }

    fn exchange_dual_ring_report(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> DualRingCycleReport {
        let dual = self.exchange_dual_ring(cycle_seq, tx_commands, rx_feedback);
        self.last_health = dual.aggregate().health;
        dual
    }

    fn execute_sdo(&mut self, request: &SdoRequest) -> SdoResponse {
        match RingDomain::for_joint(request.address.joint) {
            RingDomain::UpperBody => self.upper.execute_domain_sdo(request),
            RingDomain::LowerBody => self.lower.execute_domain_sdo(request),
        }
    }

    fn ring_health(&self) -> RingHealth {
        self.last_health
    }

    fn transport_mode(&self) -> TransportMode {
        TransportMode::EtherCrabHardware
    }
}

/// Estado interno de um servo-drive CiA 402 virtual no simulador de anéis duplos em memória.
#[cfg(any(test, feature = "sim-test-only"))]
#[derive(Debug, Clone)]
struct VirtualCia402Drive {
    station_alias: u16,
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

#[cfg(any(test, feature = "sim-test-only"))]
impl VirtualCia402Drive {
    fn new(station_alias: u16) -> Self {
        Self {
            station_alias,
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
                self.velocity_rad_s *= 0.2;
                self.position_rad += self.velocity_rad_s * dt_s;
                self.torque_nm = 0.0;
                self.temperature_c = (self.temperature_c - 0.01).clamp(25.0, 95.0);
            }
            _ => {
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

/// Simulador determinístico em memória de dois anéis redundantes EtherCAT independentes:
/// - `UpperBody`: 18 drives (aliases `1..=18`), 19 segmentos de cabo (`0..=18`)
/// - `LowerBody`: 15 drives (aliases `19..=33`), 16 segmentos de cabo (`0..=15`)
///
/// Disponível apenas sob `cfg(any(test, feature = "sim-test-only"))`.
#[cfg(any(test, feature = "sim-test-only"))]
pub struct InMemoryRedundantRing {
    drives: [VirtualCia402Drive; DOF_COUNT],
    upper_cable_intact: [bool; UPPER_DOF_COUNT + 1],
    lower_cable_intact: [bool; LOWER_DOF_COUNT + 1],
    wire_rx_scratch: [u8; RX_PDO_BYTES * DOF_COUNT],
    wire_tx_scratch: [u8; TX_PDO_BYTES * DOF_COUNT],
    upper_health: RingHealth,
    lower_health: RingHealth,
    last_health: RingHealth,
    actuator_map: ActuatorMap,
}

#[cfg(any(test, feature = "sim-test-only"))]
impl Default for InMemoryRedundantRing {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "sim-test-only"))]
impl InMemoryRedundantRing {
    /// Cria dois anéis redundantes simulados com todos os 33 drives e cabos íntegros.
    pub fn new() -> Self {
        let actuator_map = ActuatorMap::humanoid_33dof();
        let drives = core::array::from_fn(|i| {
            let spec = actuator_map.specs()[i];
            VirtualCia402Drive::new(spec.station_alias)
        });
        Self {
            drives,
            upper_cable_intact: [true; UPPER_DOF_COUNT + 1],
            lower_cable_intact: [true; LOWER_DOF_COUNT + 1],
            wire_rx_scratch: [0u8; RX_PDO_BYTES * DOF_COUNT],
            wire_tx_scratch: [0u8; TX_PDO_BYTES * DOF_COUNT],
            upper_health: RingHealth::Healthy,
            lower_health: RingHealth::Healthy,
            last_health: RingHealth::Healthy,
            actuator_map,
        }
    }

    /// Injeta ruptura física de cabo em um segmento de um grupo específico (`ActuatorGroup`).
    pub fn inject_group_cable_break(&mut self, group: ActuatorGroup, segment: usize) {
        let domain = match group {
            ActuatorGroup::UpperBody => RingDomain::UpperBody,
            ActuatorGroup::LowerBody => RingDomain::LowerBody,
        };
        self.inject_domain_cable_break(domain, segment);
    }

    /// Restaura a integridade física de um segmento de cabo em um grupo específico (`ActuatorGroup`).
    pub fn repair_group_cable(&mut self, group: ActuatorGroup, segment: usize) {
        let domain = match group {
            ActuatorGroup::UpperBody => RingDomain::UpperBody,
            ActuatorGroup::LowerBody => RingDomain::LowerBody,
        };
        self.repair_domain_cable(domain, segment);
    }

    /// Injeta ruptura física de cabo em um segmento de um domínio específico:
    /// - `UpperBody`: `segment` em `0..=18`
    /// - `LowerBody`: `segment` em `0..=15`
    pub fn inject_domain_cable_break(&mut self, domain: RingDomain, segment: usize) {
        match domain {
            RingDomain::UpperBody => {
                if segment < self.upper_cable_intact.len() {
                    self.upper_cable_intact[segment] = false;
                }
            }
            RingDomain::LowerBody => {
                if segment < self.lower_cable_intact.len() {
                    self.lower_cable_intact[segment] = false;
                }
            }
        }
    }

    /// Restaura a integridade física de um segmento de cabo em um domínio específico.
    pub fn repair_domain_cable(&mut self, domain: RingDomain, segment: usize) {
        match domain {
            RingDomain::UpperBody => {
                if segment < self.upper_cable_intact.len() {
                    self.upper_cable_intact[segment] = true;
                }
            }
            RingDomain::LowerBody => {
                if segment < self.lower_cable_intact.len() {
                    self.lower_cable_intact[segment] = true;
                }
            }
        }
    }

    /// Injeta ruptura física de cabo usando índice unificado (`0..=18` -> `UpperBody`,
    /// `19..=33` -> `LowerBody` com offset `segment - 18`).
    pub fn inject_cable_break(&mut self, segment: usize) {
        if segment <= UPPER_DOF_COUNT {
            self.inject_domain_cable_break(RingDomain::UpperBody, segment);
        } else {
            self.inject_domain_cable_break(RingDomain::LowerBody, segment - UPPER_DOF_COUNT);
        }
    }

    /// Restaura a integridade física de um segmento de cabo previamente rompido.
    pub fn repair_cable(&mut self, segment: usize) {
        if segment <= UPPER_DOF_COUNT {
            self.repair_domain_cable(RingDomain::UpperBody, segment);
        } else {
            self.repair_domain_cable(RingDomain::LowerBody, segment - UPPER_DOF_COUNT);
        }
    }

    /// Restaura todos os segmentos de cabo dos dois anéis.
    pub fn repair_all_cables(&mut self) {
        self.upper_cable_intact = [true; UPPER_DOF_COUNT + 1];
        self.lower_cable_intact = [true; LOWER_DOF_COUNT + 1];
    }

    /// Injeta sobreaquecimento em um escravo específico para testes de proteção térmica.
    pub fn inject_drive_temperature(&mut self, joint: JointId, temperature_c: f32) {
        self.drives[joint.index()].temperature_c = temperature_c;
    }

    /// Retorna se todos os 33 escravos permaneceram no estado AL `Operational`.
    pub fn all_drives_al_operational(&self) -> bool {
        self.drives.iter().all(|d| d.operational_al_state)
    }

    /// Retorna se todos os escravos de um domínio específico permaneceram em AL `Operational`.
    pub fn domain_drives_al_operational(&self, domain: RingDomain) -> bool {
        let offset = domain.global_offset();
        let count = domain.dof_count();
        self.drives[offset..offset + count]
            .iter()
            .all(|d| d.operational_al_state)
    }

    fn cables_for(&self, domain: RingDomain) -> &[bool] {
        match domain {
            RingDomain::UpperBody => &self.upper_cable_intact,
            RingDomain::LowerBody => &self.lower_cable_intact,
        }
    }

    fn primary_reachable_count(&self, domain: RingDomain) -> usize {
        let cables = self.cables_for(domain);
        let mut count = 0;
        for &intact in cables.iter().take(domain.dof_count()) {
            if !intact {
                break;
            }
            count += 1;
        }
        count
    }

    fn secondary_reachable_count(&self, domain: RingDomain) -> usize {
        let cables = self.cables_for(domain);
        let dof_count = domain.dof_count();
        let mut count = 0;
        for &intact in cables[1..=dof_count].iter().rev() {
            if !intact {
                break;
            }
            count += 1;
        }
        count
    }

    fn joint_index_by_station_alias(&self, alias: u16) -> Option<usize> {
        self.actuator_map
            .specs()
            .iter()
            .find(|spec| spec.station_alias == alias)
            .map(|spec| spec.id.index())
    }
}

#[cfg(any(test, feature = "sim-test-only"))]
impl DualRingTransport for InMemoryRedundantRing {
    fn exchange_domain_pdo(
        &mut self,
        domain: RingDomain,
        cycle_seq: u64,
        tx_commands: &[RxPdo],
        rx_feedback: &mut [TxPdo],
    ) -> RingCycleReport {
        let dof_count = domain.dof_count();
        let offset = domain.global_offset();
        let expected_wkc = domain.expected_wkc();
        debug_assert_eq!(tx_commands.len(), dof_count);
        debug_assert_eq!(rx_feedback.len(), dof_count);

        for (local_idx, cmd) in tx_commands.iter().enumerate().take(dof_count) {
            let global_idx = offset + local_idx;
            let start = global_idx * RX_PDO_BYTES;
            cmd.pack_to_slice_unchecked(&mut self.wire_rx_scratch[start..start + RX_PDO_BYTES]);
        }

        let primary_count = self.primary_reachable_count(domain);
        let secondary_count = self.secondary_reachable_count(domain);
        let ring_closed = self.cables_for(domain).iter().all(|&ok| ok);

        let mut served = [false; MAX_DOMAIN_DOFS];
        let mut primary_wkc: u16 = 0;
        let mut secondary_wkc: u16 = 0;
        let mut primary_served_count = 0usize;

        for physical_slot in 0..primary_count {
            let alias = self.drives[offset + physical_slot].station_alias;
            let Some(global_idx) = self.joint_index_by_station_alias(alias) else {
                continue;
            };
            let local_idx = global_idx - offset;
            let start = global_idx * RX_PDO_BYTES;
            let cmd = RxPdo::unpack_from_slice(&self.wire_rx_scratch[start..start + RX_PDO_BYTES])
                .expect("quadro RxPdo pré-validado");
            let tx = self.drives[global_idx].apply_rx_pdo(cmd, 0.001);
            let tx_start = global_idx * TX_PDO_BYTES;
            tx.pack_to_slice_unchecked(
                &mut self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
            );
            rx_feedback[local_idx] =
                TxPdo::unpack_from_slice(&self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES])
                    .expect("quadro TxPdo pré-validado");
            served[local_idx] = true;
            primary_served_count += 1;
            primary_wkc = primary_wkc.saturating_add(WKC_PER_SLAVE);
        }

        let secondary_start = dof_count.saturating_sub(secondary_count);
        for physical_slot in (secondary_start..dof_count).rev() {
            let alias = self.drives[offset + physical_slot].station_alias;
            let Some(global_idx) = self.joint_index_by_station_alias(alias) else {
                continue;
            };
            let local_idx = global_idx - offset;
            secondary_wkc = secondary_wkc.saturating_add(WKC_PER_SLAVE);
            if !served[local_idx] {
                let start = global_idx * RX_PDO_BYTES;
                let cmd =
                    RxPdo::unpack_from_slice(&self.wire_rx_scratch[start..start + RX_PDO_BYTES])
                        .expect("quadro RxPdo pré-validado");
                let tx = self.drives[global_idx].apply_rx_pdo(cmd, 0.001);
                let tx_start = global_idx * TX_PDO_BYTES;
                tx.pack_to_slice_unchecked(
                    &mut self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                );
                rx_feedback[local_idx] = TxPdo::unpack_from_slice(
                    &self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                )
                .expect("quadro TxPdo pré-validado");
                served[local_idx] = true;
            }
        }

        if ring_closed {
            primary_wkc = expected_wkc;
            secondary_wkc = expected_wkc;
        }

        let served_count = served[..dof_count].iter().filter(|&&ok| ok).count();
        let dc_offset_ns = ((cycle_seq % 7) as i64 - 3) * 150;
        let report = reconcile_domain_ring_cycle(
            domain,
            cycle_seq,
            primary_wkc,
            secondary_wkc,
            served_count,
            primary_served_count,
            dc_offset_ns,
            0,
        );

        match domain {
            RingDomain::UpperBody => self.upper_health = report.health,
            RingDomain::LowerBody => self.lower_health = report.health,
        }
        report
    }

    fn domain_health(&self, domain: RingDomain) -> RingHealth {
        match domain {
            RingDomain::UpperBody => self.upper_health,
            RingDomain::LowerBody => self.lower_health,
        }
    }
}

#[cfg(any(test, feature = "sim-test-only"))]
impl RedundantRingTransport for InMemoryRedundantRing {
    fn exchange_pdo_ring(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> RingCycleReport {
        let dual = self.exchange_dual_ring(cycle_seq, tx_commands, rx_feedback);
        let agg = dual.aggregate();
        self.last_health = agg.health;
        agg
    }

    fn exchange_dual_ring_report(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> DualRingCycleReport {
        let dual = self.exchange_dual_ring(cycle_seq, tx_commands, rx_feedback);
        self.last_health = dual.aggregate().health;
        dual
    }

    fn execute_sdo(&mut self, request: &SdoRequest) -> SdoResponse {
        let joint = request.address.joint;
        let domain = RingDomain::for_joint(joint);
        let offset = domain.global_offset();
        let dof_count = domain.dof_count();
        let local_idx = joint.index() - offset;
        let primary_count = self.primary_reachable_count(domain);
        let secondary_count = self.secondary_reachable_count(domain);
        let reachable =
            local_idx < primary_count || local_idx >= dof_count.saturating_sub(secondary_count);

        if !reachable {
            return SdoResponse {
                request_id: request.request_id,
                address: request.address,
                result: Err(SdoError::SlaveUnreachable),
            };
        }

        let spec = self.actuator_map.spec(joint);
        let drive = &mut self.drives[joint.index()];
        let idx = request.address.index;
        let sub = request.address.subindex;

        let result = match &request.operation {
            SdoOperation::Read => match (idx, sub) {
                coe_index::ERROR_REGISTER => Ok(Some(SdoValue::U8(if drive.error_code == 0 {
                    0
                } else {
                    1
                }))),
                coe_index::MANUFACTURER_DEVICE_NAME => Ok(Some(SdoValue::Text(format!(
                    "ARKHE-CIA402-{}",
                    joint.name()
                )))),
                coe_index::STATUSWORD => Ok(Some(SdoValue::U16(drive.state.to_statusword()))),
                coe_index::MAX_TORQUE => Ok(Some(SdoValue::U16(drive.max_torque_param))),
                coe_index::MAX_PROFILE_VELOCITY => {
                    Ok(Some(SdoValue::U32(drive.max_profile_velocity)))
                }
                coe_index::SOFTWARE_POSITION_LIMIT_MIN => {
                    Ok(Some(SdoValue::F32(spec.limits.min_position_rad)))
                }
                coe_index::SOFTWARE_POSITION_LIMIT_MAX => {
                    Ok(Some(SdoValue::F32(spec.limits.max_position_rad)))
                }
                coe_index::DRIVE_TEMPERATURE_C => Ok(Some(SdoValue::F32(drive.temperature_c))),
                _ => Err(SdoError::ObjectNotFound {
                    index: idx,
                    subindex: sub,
                }),
            },
            SdoOperation::Write(val) => match ((idx, sub), val) {
                (coe_index::MAX_TORQUE, SdoValue::U16(v)) => {
                    drive.max_torque_param = *v;
                    Ok(None)
                }
                (coe_index::MAX_PROFILE_VELOCITY, SdoValue::U32(v)) => {
                    drive.max_profile_velocity = *v;
                    Ok(None)
                }
                (coe_index::STATUSWORD | coe_index::ERROR_REGISTER, _) => {
                    Err(SdoError::ReadOnlyObject {
                        index: idx,
                        subindex: sub,
                    })
                }
                _ => Err(SdoError::ObjectNotFound {
                    index: idx,
                    subindex: sub,
                }),
            },
        };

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
        TransportMode::InMemorySimulation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_pdu_timeout_is_400us() {
        assert_eq!(DEFAULT_PDU_TIMEOUT_US, 400);
        let cfg = EtherCrabHardwareConfig::default_1khz("eth0", "eth1");
        assert_eq!(cfg.pdu_timeout_us, 400);
    }

    #[test]
    fn poll_pair_with_deadline_enforces_400us_timeout_without_tokio() {
        let start = Instant::now();
        let (r1, r2) = poll_pair_with_deadline(
            std::future::pending::<()>(),
            std::future::ready(42u32),
            Duration::from_micros(DEFAULT_PDU_TIMEOUT_US),
        );
        let elapsed = start.elapsed();
        assert_eq!(r1, None);
        assert_eq!(r2, Some(42));
        assert!(elapsed >= Duration::from_micros(DEFAULT_PDU_TIMEOUT_US));
        assert!(
            elapsed < Duration::from_millis(50),
            "poll determinístico não deve bloquear além do prazo: {elapsed:?}"
        );
    }

    #[test]
    fn failed_connect_releases_raii_storage_with_zero_leaks() {
        let before = active_ethercrab_storage_allocations();
        let cfg = EtherCrabDualRingConfig::default_1khz(
            "arkhe_missing_up0",
            "arkhe_missing_us1",
            "arkhe_missing_lp2",
            "arkhe_missing_ls3",
        );
        let err = EtherCrabDualRing::connect(cfg)
            .err()
            .expect("interface inexistente deve falhar");
        assert!(matches!(err, EtherCrabTransportError::InterfaceBind { .. }));
        assert_eq!(active_ethercrab_storage_allocations(), before);
    }

    #[test]
    fn validate_domain_station_aliases_rejects_zero_duplicate_and_cross_domain() {
        let map = ActuatorMap::humanoid_33dof();
        let valid_upper: Vec<u16> = (1..=18).collect();
        assert!(validate_domain_station_aliases(RingDomain::UpperBody, &valid_upper, &map).is_ok());

        // Alias zero
        assert!(matches!(
            validate_domain_station_aliases(RingDomain::UpperBody, &[0, 2], &map),
            Err(EtherCrabTransportError::InvalidStationAlias { alias: 0, .. })
        ));
        // Alias duplicado
        assert!(matches!(
            validate_domain_station_aliases(RingDomain::UpperBody, &[1, 1], &map),
            Err(EtherCrabTransportError::InvalidStationAlias { alias: 1, .. })
        ));
        // Alias de outro domínio (19 pertence ao LowerBody)
        assert!(matches!(
            validate_domain_station_aliases(RingDomain::UpperBody, &[1, 19], &map),
            Err(EtherCrabTransportError::InvalidStationAlias { alias: 19, .. })
        ));
    }
}
