//! Topologia de anel redundante EtherCAT com envio simultâneo nas portas
//! primária e secundária, reconciliação do Working Counter (WKC) por ciclo
//! e modo de simulação em memória para testes de injeção de falha em CI.

use crate::actuators::{
    ActuatorGroup, ActuatorMap, JointId, DOF_COUNT, LOWER_DOF_COUNT, UPPER_DOF_COUNT,
};
#[cfg(any(test, feature = "sim-test-only"))]
use crate::cia402::Cia402State;
use crate::cia402::{RxPdo, TxPdo, RX_PDO_BYTES, TX_PDO_BYTES};
#[cfg(any(test, feature = "sim-test-only"))]
use crate::sdo::SdoAddress;
use crate::sdo::{coe_index, SdoError, SdoOperation, SdoRequest, SdoResponse, SdoValue};
use ethercrab::std::{ethercat_now, tx_rx_task};
use ethercrab::subdevice_group::Op;
use ethercrab::{
    DefaultLock, MainDevice, MainDeviceConfig, PduStorage, RetryBehaviour, SubDeviceGroup,
    SubDeviceState, Timeouts,
};
use ethercrab_wire::{EtherCrabWireRead, EtherCrabWireWrite};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Wake, Waker};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Domínio físico de cada anel redundante EtherCAT (SNU TOCABI / especificação canônica):
/// - `UpperBody`: 18 DOF (tronco, pescoço e braços, station aliases `1..=18`)
/// - `LowerBody`: 15 DOF (pelve e pernas, station aliases `19..=33`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RingDomain {
    UpperBody,
    LowerBody,
}

impl RingDomain {
    /// Número de juntas (escravos CiA 402) pertencentes a este anel.
    pub const fn dof_count(self) -> usize {
        match self {
            Self::UpperBody => UPPER_DOF_COUNT,
            Self::LowerBody => LOWER_DOF_COUNT,
        }
    }

    /// Índice base global em `JointId::ALL` (`0` para superior, `18` para inferior).
    pub const fn global_offset(self) -> usize {
        match self {
            Self::UpperBody => 0,
            Self::LowerBody => UPPER_DOF_COUNT,
        }
    }

    /// Working Counter esperado para este anel isolado (`dof_count * WKC_PER_SLAVE`).
    pub const fn expected_wkc(self) -> u16 {
        (self.dof_count() as u16) * WKC_PER_SLAVE
    }

    /// Grupo de atuadores correspondente.
    pub const fn actuator_group(self) -> ActuatorGroup {
        match self {
            Self::UpperBody => ActuatorGroup::UpperBody,
            Self::LowerBody => ActuatorGroup::LowerBody,
        }
    }

    /// Faixa inclusiva de station aliases esperados no EEPROM para este domínio.
    pub const fn expected_alias_range(self) -> (u16, u16) {
        match self {
            Self::UpperBody => (1, UPPER_DOF_COUNT as u16),
            Self::LowerBody => ((UPPER_DOF_COUNT as u16) + 1, DOF_COUNT as u16),
        }
    }

    /// Resolve o domínio a partir de uma junta.
    pub const fn for_joint(joint: JointId) -> Self {
        match joint.group() {
            ActuatorGroup::UpperBody => Self::UpperBody,
            ActuatorGroup::LowerBody => Self::LowerBody,
        }
    }

    /// Nome simbólico estável para logs e threads RT.
    pub const fn name(self) -> &'static str {
        match self {
            Self::UpperBody => "upper",
            Self::LowerBody => "lower",
        }
    }
}

/// Prazo determinístico padrão de troca PDU por anel em microssegundos (400 µs).
pub const DEFAULT_PDU_TIMEOUT_US: u64 = 400;
/// Working Counter esperado para o anel superior (18 DOF * 3).
pub const UPPER_RING_WKC: u16 = (UPPER_DOF_COUNT as u16) * WKC_PER_SLAVE;
/// Working Counter esperado para o anel inferior (15 DOF * 3).
pub const LOWER_RING_WKC: u16 = (LOWER_DOF_COUNT as u16) * WKC_PER_SLAVE;
/// Número máximo de juntas em um único domínio de anel (`max(18, 15) = 18`).
pub const MAX_DOMAIN_DOFS: usize = UPPER_DOF_COUNT;

/// Modo de transporte ativo no mestre EtherCAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportMode {
    /// Hardware real via `ethercrab` sobre quatro interfaces Ethernet Linux em dois anéis redundantes.
    EtherCrabHardware,
    /// Simulação determinística em memória (requer opt-in explícito `--simulate` + `sim-test-only`).
    InMemorySimulation,
}

/// Erros de inicialização ou operação do transporte real EtherCrab.
#[derive(Debug, Error)]
pub enum EtherCrabTransportError {
    #[error("interface de rede inválida: {0}")]
    InvalidInterface(String),
    #[error("falha ao criar runtime assíncrono de I/O EtherCAT: {0}")]
    RuntimeInit(std::io::Error),
    #[error("falha ao abrir interface Ethernet '{interface}' para TX/RX EtherCAT: {source}")]
    InterfaceBind {
        interface: String,
        #[source]
        source: std::io::Error,
    },
    #[error("falha na inicialização EtherCrab na interface '{interface}': {message}")]
    EtherCrabInit { interface: String, message: String },
    #[error("slots estáticos de PduStorage esgotados no processo (limite {capacity})")]
    StaticSlotExhausted { capacity: usize },
    #[error("station alias inválido no domínio {domain:?}: {message}")]
    InvalidStationAlias { domain: RingDomain, message: String },
}

/// Valida os `station_alias` lidos do EEPROM na transição `PreOp -> SafeOp` para um domínio
/// (`UpperBody`: 18 DOF, aliases `1..=18`; `LowerBody`: 15 DOF, aliases `19..=33`).
///
/// Falha em modo fail-closed se houver alias zero, desconhecido, fora do domínio, duplicado
/// ou contagem divergente do esperado.
pub fn validate_domain_station_aliases(
    domain: RingDomain,
    discovered_aliases: &[u16],
    actuator_map: &ActuatorMap,
) -> Result<[Option<JointId>; MAX_DOMAIN_DOFS], EtherCrabTransportError> {
    let expected_count = domain.dof_count();
    if discovered_aliases.len() != expected_count {
        return Err(EtherCrabTransportError::InvalidStationAlias {
            domain,
            message: format!(
                "esperados {expected_count} escravos no domínio {domain:?}, encontrados {}",
                discovered_aliases.len()
            ),
        });
    }

    let mut slot_to_joint = [None; MAX_DOMAIN_DOFS];
    let mut seen = [false; DOF_COUNT];

    for (slot, &alias) in discovered_aliases.iter().enumerate() {
        if alias == 0 {
            return Err(EtherCrabTransportError::InvalidStationAlias {
                domain,
                message: format!(
                    "escravo na posição {slot} possui station_alias=0 (EEPROM não configurado)"
                ),
            });
        }
        let Some(spec) = actuator_map
            .specs()
            .iter()
            .find(|spec| spec.station_alias == alias)
        else {
            return Err(EtherCrabTransportError::InvalidStationAlias {
                domain,
                message: format!("station_alias {alias} não cadastrado no ActuatorMap"),
            });
        };
        if spec.group != domain.actuator_group() {
            return Err(EtherCrabTransportError::InvalidStationAlias {
                domain,
                message: format!(
                    "station_alias {alias} pertence a {:?}, incompatível com domínio {domain:?}",
                    spec.group
                ),
            });
        }
        let idx = spec.id.index();
        if seen[idx] {
            return Err(EtherCrabTransportError::InvalidStationAlias {
                domain,
                message: format!("station_alias duplicado {alias} para junta {:?}", spec.id),
            });
        }
        seen[idx] = true;
        slot_to_joint[slot] = Some(spec.id);
    }

    Ok(slot_to_joint)
}

/// Contribuição esperada de Working Counter por escravo em um ciclo LRW (leitura + escrita).
pub const WKC_PER_SLAVE: u16 = 3;
/// Working Counter esperado para o grupo superior (18 DOF).
pub const EXPECTED_UPPER_WKC: u16 = (UPPER_DOF_COUNT as u16) * WKC_PER_SLAVE;
/// Working Counter esperado para o grupo inferior (15 DOF).
pub const EXPECTED_LOWER_WKC: u16 = (LOWER_DOF_COUNT as u16) * WKC_PER_SLAVE;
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

/// Relatório determinístico de um grupo lógico EtherCAT (18 DOF superior ou 15 DOF inferior).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRingCycleReport {
    pub group: ActuatorGroup,
    pub primary_wkc: u16,
    pub secondary_wkc: u16,
    pub reconciled_wkc: u16,
    pub expected_wkc: u16,
    pub health: RingHealth,
    pub bidirectional_active: bool,
    /// Desvio estimado de Distributed Clocks (DC) em nanossegundos.
    pub dc_offset_ns: i64,
    /// Número de portas que expiraram o timeout explícito de PDU neste ciclo (0..=2).
    pub timed_out_ports: u8,
}

impl GroupRingCycleReport {
    /// Relatório inicial saudável (pré-primeiro ciclo) para o grupo informado.
    pub const fn initial(group: ActuatorGroup) -> Self {
        let expected_wkc = match group {
            ActuatorGroup::UpperBody => EXPECTED_UPPER_WKC,
            ActuatorGroup::LowerBody => EXPECTED_LOWER_WKC,
        };
        Self {
            group,
            primary_wkc: 0,
            secondary_wkc: 0,
            reconciled_wkc: 0,
            expected_wkc,
            health: RingHealth::Healthy,
            bidirectional_active: false,
            dc_offset_ns: 0,
            timed_out_ports: 0,
        }
    }
}

/// Relatório determinístico de uma troca cíclica PDO no anel redundante de grupos duplos (sem alocação).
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
    /// Relatório isolado do anel redundante superior (18 DOF).
    pub upper: GroupRingCycleReport,
    /// Relatório isolado do anel redundante inferior (15 DOF).
    pub lower: GroupRingCycleReport,
}

/// Tabela fixa (sem alocação no heap) que resolve `configured_address` / `station_alias` -> `JointId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StationAliasTable {
    entries: [(u16, JointId); DOF_COUNT],
}

impl StationAliasTable {
    /// Constrói a tabela canônica de station alias (`1..=18` superior, `19..=33` inferior)
    /// a partir do [`ActuatorMap`].
    pub const fn from_actuator_map(map: &ActuatorMap) -> Self {
        let mut entries = [(0u16, JointId::TorsoYaw); DOF_COUNT];
        let specs = map.specs();
        let mut i = 0;
        while i < DOF_COUNT {
            entries[i] = (specs[i].station_alias, specs[i].id);
            i += 1;
        }
        Self { entries }
    }

    /// Resolve um `station_alias` (ou `configured_address`) para `JointId` sem alocação.
    pub const fn resolve_joint(&self, address: u16) -> Option<JointId> {
        let mut i = 0;
        while i < DOF_COUNT {
            if self.entries[i].0 == address {
                return Some(self.entries[i].1);
            }
            i += 1;
        }
        None
    }

    /// Resolve um endereço exigindo pertencimento ao `ActuatorGroup` esperado (fail-closed).
    pub const fn resolve_for_group(
        &self,
        address: u16,
        expected: ActuatorGroup,
    ) -> Option<JointId> {
        let Some(joint) = self.resolve_joint(address) else {
            return None;
        };
        let same_group = matches!(
            (joint.group(), expected),
            (ActuatorGroup::UpperBody, ActuatorGroup::UpperBody)
                | (ActuatorGroup::LowerBody, ActuatorGroup::LowerBody)
        );
        if same_group {
            Some(joint)
        } else {
            None
        }
    }

    /// Retorna o station alias canônico configurado para a junta informada.
    pub const fn alias_for(&self, joint: JointId) -> u16 {
        self.entries[joint.index()].0
    }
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

/// Configuração de hardware real baseada em `ethercrab` para dois pares de interfaces
/// Linux `PREEMPT_RT` (upper body 18 DOF e lower body 15 DOF).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtherCrabHardwareConfig {
    pub upper_primary_interface: String,
    pub upper_secondary_interface: String,
    pub lower_primary_interface: String,
    pub lower_secondary_interface: String,
    pub cycle_period_us: u64,
    pub max_jitter_us: u64,
    pub pdu_timeout_us: u64,
}

impl EtherCrabHardwareConfig {
    /// Perfil padrão de grupos duplos para barramento humanóide de 33 DOF (18 + 15) a 1 kHz
    /// com timeout PDU de 600 µs e jitter alvo < 100 µs.
    pub fn default_1khz_dual_group(
        upper_primary: impl Into<String>,
        upper_secondary: impl Into<String>,
        lower_primary: impl Into<String>,
        lower_secondary: impl Into<String>,
    ) -> Self {
        Self {
            upper_primary_interface: upper_primary.into(),
            upper_secondary_interface: upper_secondary.into(),
            lower_primary_interface: lower_primary.into(),
            lower_secondary_interface: lower_secondary.into(),
            cycle_period_us: 1_000,
            max_jitter_us: 100,
            pdu_timeout_us: DEFAULT_PDU_TIMEOUT_US,
        }
    }

    /// Constrói `ethercrab::Timeouts` aderente ao orçamento de tempo real (600 µs PDU).
    pub fn ethercrab_timeouts(&self) -> Timeouts {
        Timeouts {
            state_transition: Duration::from_secs(5),
            pdu: Duration::from_micros(self.pdu_timeout_us),
            eeprom: Duration::from_millis(10),
            wait_loop_delay: Duration::from_micros(20),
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

/// Configuração de hardware para a topologia de anéis duplos independentes (4 interfaces Ethernet):
/// - `upper`: 18 DOF superiores (tronco, pescoço e braços)
/// - `lower`: 15 DOF inferiores (pelve e pernas)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtherCrabDualRingConfig {
    pub hardware: EtherCrabHardwareConfig,
}

impl EtherCrabDualRingConfig {
    /// Constrói configuração padrão de 1 kHz com quatro interfaces Linux dedicadas.
    pub fn default_1khz(
        upper_primary: impl Into<String>,
        upper_secondary: impl Into<String>,
        lower_primary: impl Into<String>,
        lower_secondary: impl Into<String>,
    ) -> Self {
        Self {
            hardware: EtherCrabHardwareConfig::default_1khz_dual_group(
                upper_primary,
                upper_secondary,
                lower_primary,
                lower_secondary,
            ),
        }
    }

    /// Valida que todas as quatro interfaces são não vazias e mutuamente distintas.
    pub fn validate(&self) -> Result<(), EtherCrabTransportError> {
        let ifaces = [
            (
                "upper.primary",
                self.hardware.upper_primary_interface.trim(),
            ),
            (
                "upper.secondary",
                self.hardware.upper_secondary_interface.trim(),
            ),
            (
                "lower.primary",
                self.hardware.lower_primary_interface.trim(),
            ),
            (
                "lower.secondary",
                self.hardware.lower_secondary_interface.trim(),
            ),
        ];
        for (label, name) in ifaces {
            if name.is_empty() {
                return Err(EtherCrabTransportError::InvalidInterface(format!(
                    "interface '{label}' não pode ser vazia"
                )));
            }
        }
        for i in 0..ifaces.len() {
            for j in (i + 1)..ifaces.len() {
                if ifaces[i].1 == ifaces[j].1 {
                    return Err(EtherCrabTransportError::InvalidInterface(format!(
                        "interfaces '{}' e '{}' devem ser distintas ('{}')",
                        ifaces[i].0, ifaces[j].0, ifaces[i].1
                    )));
                }
            }
        }
        Ok(())
    }
}

impl From<EtherCrabHardwareConfig> for EtherCrabDualRingConfig {
    fn from(hardware: EtherCrabHardwareConfig) -> Self {
        Self { hardware }
    }
}

/// Relatório consolidado de uma troca cíclica PDO nos dois anéis redundantes independentes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualRingCycleReport {
    pub cycle_seq: u64,
    pub upper: RingCycleReport,
    pub lower: RingCycleReport,
}

impl DualRingCycleReport {
    /// Converte o relatório de anel duplo em um relatório agregado compatível de 33 DOF.
    pub fn aggregate(&self) -> RingCycleReport {
        let primary_wkc = self
            .upper
            .primary_wkc
            .saturating_add(self.lower.primary_wkc);
        let secondary_wkc = self
            .upper
            .secondary_wkc
            .saturating_add(self.lower.secondary_wkc);
        let reconciled_wkc = self
            .upper
            .reconciled_wkc
            .saturating_add(self.lower.reconciled_wkc);
        let expected_wkc = self
            .upper
            .expected_wkc
            .saturating_add(self.lower.expected_wkc);
        let health = match (self.upper.health, self.lower.health) {
            (RingHealth::DoubleBreakFault { .. }, _) | (_, RingHealth::DoubleBreakFault { .. }) => {
                RingHealth::DoubleBreakFault {
                    reconciled_wkc,
                    expected_wkc,
                }
            }
            (RingHealth::Healthy, RingHealth::Healthy) => RingHealth::Healthy,
            (
                RingHealth::DegradedSingleBreak {
                    break_after_slave, ..
                },
                _,
            ) => RingHealth::DegradedSingleBreak {
                break_after_slave,
                primary_wkc,
                secondary_wkc,
            },
            (
                RingHealth::Healthy,
                RingHealth::DegradedSingleBreak {
                    break_after_slave, ..
                },
            ) => RingHealth::DegradedSingleBreak {
                break_after_slave: break_after_slave.map(|idx| idx + UPPER_DOF_COUNT),
                primary_wkc,
                secondary_wkc,
            },
        };
        let bidirectional_active =
            self.upper.bidirectional_active || self.lower.bidirectional_active;
        let dc_offset_ns =
            if self.upper.dc_offset_ns.unsigned_abs() >= self.lower.dc_offset_ns.unsigned_abs() {
                self.upper.dc_offset_ns
            } else {
                self.lower.dc_offset_ns
            };
        RingCycleReport {
            cycle_seq: self.cycle_seq,
            primary_wkc,
            secondary_wkc,
            reconciled_wkc,
            expected_wkc,
            health,
            bidirectional_active,
            dc_offset_ns,
            upper: self.upper.upper,
            lower: self.lower.lower,
        }
    }
}

/// Abstração de transporte para barramento de dois anéis redundantes independentes
/// (`UpperBody` com 18 DOF e `LowerBody` com 15 DOF).
pub trait DualRingTransport {
    /// Executa uma troca síncrona PDO apenas no domínio informado (`UpperBody` ou `LowerBody`),
    /// sem interferir no outro anel e sem alocações no heap.
    fn exchange_domain_pdo(
        &mut self,
        domain: RingDomain,
        cycle_seq: u64,
        tx_commands: &[RxPdo],
        rx_feedback: &mut [TxPdo],
    ) -> RingCycleReport;

    /// Executa a troca PDO nos dois anéis e retorna o relatório separado por domínio.
    fn exchange_dual_ring(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> DualRingCycleReport {
        let (upper_tx, lower_tx) = tx_commands.split_at(UPPER_DOF_COUNT);
        let (upper_rx, lower_rx) = rx_feedback.split_at_mut(UPPER_DOF_COUNT);
        let upper = self.exchange_domain_pdo(RingDomain::UpperBody, cycle_seq, upper_tx, upper_rx);
        let lower = self.exchange_domain_pdo(RingDomain::LowerBody, cycle_seq, lower_tx, lower_rx);
        DualRingCycleReport {
            cycle_seq,
            upper,
            lower,
        }
    }

    /// Retorna o estado atual de saúde de um domínio específico.
    fn domain_health(&self, domain: RingDomain) -> RingHealth;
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

    /// Executa a troca PDO retornando relatórios separados por domínio (`UpperBody` e `LowerBody`).
    fn exchange_dual_ring_report(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> DualRingCycleReport {
        let aggregate = self.exchange_pdo_ring(cycle_seq, tx_commands, rx_feedback);
        DualRingCycleReport {
            cycle_seq,
            upper: RingCycleReport {
                expected_wkc: UPPER_RING_WKC,
                ..aggregate
            },
            lower: RingCycleReport {
                expected_wkc: LOWER_RING_WKC,
                ..aggregate
            },
        }
    }

    /// Executa uma transação assíncrona SDO fora do caminho crítico RT.
    fn execute_sdo(&mut self, request: &SdoRequest) -> SdoResponse;

    /// Retorna o estado atual de saúde do anel.
    fn ring_health(&self) -> RingHealth;

    /// Identifica explicitamente o modo de transporte (hardware real vs simulação).
    fn transport_mode(&self) -> TransportMode;
}

/// Reconcilia WKC, saúde do anel e desvio de Distributed Clocks de um grupo lógico
/// (`UpperBody` 18 DOF ou `LowerBody` 15 DOF), sem alocação.
#[allow(clippy::too_many_arguments)]
pub fn reconcile_group_ring_cycle(
    group: ActuatorGroup,
    primary_wkc: u16,
    secondary_wkc: u16,
    served_count: usize,
    primary_served_count: usize,
    dc_offset_ns: i64,
    timed_out_ports: u8,
) -> GroupRingCycleReport {
    let expected_slaves = match group {
        ActuatorGroup::UpperBody => UPPER_DOF_COUNT,
        ActuatorGroup::LowerBody => LOWER_DOF_COUNT,
    };
    let expected_wkc = (expected_slaves as u16) * WKC_PER_SLAVE;
    let reconciled_wkc = (served_count as u16).saturating_mul(WKC_PER_SLAVE);
    let primary_full = primary_wkc >= expected_wkc && primary_served_count == expected_slaves;
    let secondary_full = secondary_wkc >= expected_wkc;

    let health =
        if primary_full && secondary_full && reconciled_wkc == expected_wkc && timed_out_ports == 0
        {
            RingHealth::Healthy
        } else if reconciled_wkc == expected_wkc {
            let break_after = if primary_served_count == 0 {
                None
            } else {
                Some(primary_served_count - 1)
            };
            RingHealth::DegradedSingleBreak {
                break_after_slave: break_after,
                primary_wkc,
                secondary_wkc,
            }
        } else {
            RingHealth::DoubleBreakFault {
                reconciled_wkc,
                expected_wkc,
            }
        };

    let bidirectional_active = matches!(health, RingHealth::DegradedSingleBreak { .. });

    GroupRingCycleReport {
        group,
        primary_wkc,
        secondary_wkc,
        reconciled_wkc,
        expected_wkc,
        health,
        bidirectional_active,
        dc_offset_ns,
        timed_out_ports,
    }
}

/// Combina os relatórios isolados dos grupos superior (18 DOF) e inferior (15 DOF) em um
/// [`RingCycleReport`] consolidado sem alocação.
pub fn reconcile_dual_group_ring_cycle(
    cycle_seq: u64,
    upper: GroupRingCycleReport,
    lower: GroupRingCycleReport,
) -> RingCycleReport {
    let primary_wkc = upper.primary_wkc.saturating_add(lower.primary_wkc);
    let secondary_wkc = upper.secondary_wkc.saturating_add(lower.secondary_wkc);
    let reconciled_wkc = upper.reconciled_wkc.saturating_add(lower.reconciled_wkc);
    let expected_wkc = upper.expected_wkc.saturating_add(lower.expected_wkc);
    let dc_offset_ns = if upper.dc_offset_ns.unsigned_abs() >= lower.dc_offset_ns.unsigned_abs() {
        upper.dc_offset_ns
    } else {
        lower.dc_offset_ns
    };

    let health = match (upper.health, lower.health) {
        (RingHealth::Healthy, RingHealth::Healthy) => RingHealth::Healthy,
        (RingHealth::DoubleBreakFault { .. }, _) | (_, RingHealth::DoubleBreakFault { .. }) => {
            RingHealth::DoubleBreakFault {
                reconciled_wkc,
                expected_wkc,
            }
        }
        (
            RingHealth::DegradedSingleBreak {
                break_after_slave, ..
            },
            _,
        ) => RingHealth::DegradedSingleBreak {
            break_after_slave,
            primary_wkc,
            secondary_wkc,
        },
        (
            RingHealth::Healthy,
            RingHealth::DegradedSingleBreak {
                break_after_slave, ..
            },
        ) => RingHealth::DegradedSingleBreak {
            break_after_slave: break_after_slave.map(|idx| idx + UPPER_DOF_COUNT),
            primary_wkc,
            secondary_wkc,
        },
    };

    let bidirectional_active = upper.bidirectional_active || lower.bidirectional_active;

    RingCycleReport {
        cycle_seq,
        primary_wkc,
        secondary_wkc,
        reconciled_wkc,
        expected_wkc,
        health,
        bidirectional_active,
        dc_offset_ns,
        upper,
        lower,
    }
}

/// Reconcilia WKC, saúde do anel e desvio de Distributed Clocks a partir das
/// leituras medidas nas portas primária e secundária (função pura sem alocação).
#[allow(clippy::too_many_arguments)]
pub fn reconcile_ring_cycle(
    cycle_seq: u64,
    primary_wkc: u16,
    secondary_wkc: u16,
    served_count: usize,
    primary_served_count: usize,
    dc_offset_ns: i64,
) -> RingCycleReport {
    let upper_served = served_count.min(UPPER_DOF_COUNT);
    let lower_served = served_count
        .saturating_sub(UPPER_DOF_COUNT)
        .min(LOWER_DOF_COUNT);
    let upper_primary = primary_served_count.min(UPPER_DOF_COUNT);
    let lower_primary = primary_served_count
        .saturating_sub(UPPER_DOF_COUNT)
        .min(LOWER_DOF_COUNT);
    let upper = reconcile_group_ring_cycle(
        ActuatorGroup::UpperBody,
        primary_wkc.min(EXPECTED_UPPER_WKC),
        secondary_wkc.min(EXPECTED_UPPER_WKC),
        upper_served,
        upper_primary,
        dc_offset_ns,
        0,
    );
    let lower = reconcile_group_ring_cycle(
        ActuatorGroup::LowerBody,
        primary_wkc.saturating_sub(EXPECTED_UPPER_WKC),
        secondary_wkc.saturating_sub(EXPECTED_UPPER_WKC),
        lower_served,
        lower_primary,
        dc_offset_ns,
        0,
    );
    let expected_wkc = EXPECTED_RING_WKC;
    let reconciled_wkc = (served_count as u16).saturating_mul(WKC_PER_SLAVE);
    let primary_full = primary_wkc >= expected_wkc && primary_served_count == DOF_COUNT;
    let secondary_full = secondary_wkc >= expected_wkc;

    let health = if primary_full && secondary_full && reconciled_wkc == expected_wkc {
        RingHealth::Healthy
    } else if reconciled_wkc == expected_wkc {
        let break_after = if primary_served_count == 0 {
            None
        } else {
            Some(primary_served_count - 1)
        };
        RingHealth::DegradedSingleBreak {
            break_after_slave: break_after,
            primary_wkc,
            secondary_wkc,
        }
    } else {
        RingHealth::DoubleBreakFault {
            reconciled_wkc,
            expected_wkc,
        }
    };

    let bidirectional_active = matches!(health, RingHealth::DegradedSingleBreak { .. });

    RingCycleReport {
        cycle_seq,
        primary_wkc,
        secondary_wkc,
        reconciled_wkc,
        expected_wkc,
        health,
        bidirectional_active,
        dc_offset_ns,
        upper,
        lower,
    }
}

/// Capacidade de quadros simultâneos no buffer estático `PduStorage` do EtherCrab.
const ETHERCRAB_MAX_FRAMES: usize = 16;
/// Tamanho máximo de payload PDU por quadro Ethernet.
const ETHERCRAB_MAX_PDU_DATA: usize = PduStorage::element_size(1100);
/// Limite superior de subdispositivos por grupo EtherCrab (>= 18 upper e >= 15 lower).
const ETHERCRAB_MAX_GROUP_SUBDEVICES: usize = 32;
/// Tamanho máximo da Process Data Image por grupo (>= 18 * (15 + 20) = 630 bytes).
const ETHERCRAB_MAX_GROUP_PDI: usize = 1024;

/// Contador global de alocações ativas de `PduStorage` do EtherCrab (usado na auditoria de memória).
static ACTIVE_ETHERCRAB_STORAGES: AtomicUsize = AtomicUsize::new(0);

/// Retorna quantas alocações de `PduStorage` do EtherCrab estão vivas no momento.
/// Deve retornar `0` após o descarte ou falha de inicialização de todas as instâncias.
pub fn active_ethercrab_storage_allocations() -> usize {
    ACTIVE_ETHERCRAB_STORAGES.load(Ordering::Acquire)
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
    group: Option<
        SubDeviceGroup<ETHERCRAB_MAX_GROUP_SUBDEVICES, ETHERCRAB_MAX_GROUP_PDI, DefaultLock, Op>,
    >,
    /// Mapeamento fixo `slot_no_grupo -> JointId` resolvido na inicialização via `StationAliasTable`.
    slot_joints: [Option<JointId>; ETHERCRAB_MAX_GROUP_SUBDEVICES],
    resources: OwnedEtherCrabPortResources,
}

impl Drop for EtherCrabPort {
    fn drop(&mut self) {
        let _ = self.group.take();
    }
}

/// Par redundante (porta primária e secundária) de um grupo lógico EtherCAT (18 ou 15 DOF).
struct EtherCrabGroupPair {
    group: ActuatorGroup,
    primary: EtherCrabPort,
    secondary: EtherCrabPort,
}

impl EtherCrabGroupPair {
    fn write_outputs(&self, wire_rx_scratch: &[u8; RX_PDO_BYTES * DOF_COUNT]) {
        for port in [&self.primary, &self.secondary] {
            let Some(group) = port.group.as_ref() else {
                continue;
            };
            let maindevice = port.resources.maindevice();
            for (slot_idx, subdevice) in group
                .iter(maindevice)
                .enumerate()
                .take(ETHERCRAB_MAX_GROUP_SUBDEVICES)
            {
                let Some(joint) = port.slot_joints[slot_idx] else {
                    continue;
                };
                let mut outputs = subdevice.outputs_raw_mut();
                let start = joint.index() * RX_PDO_BYTES;
                let copy_len = outputs.len().min(RX_PDO_BYTES);
                outputs[..copy_len].copy_from_slice(&wire_rx_scratch[start..start + copy_len]);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_and_reconcile(
        &self,
        primary_res: Option<
            Result<
                ethercrab::TxRxResponse<ETHERCRAB_MAX_GROUP_SUBDEVICES, Option<u64>>,
                ethercrab::error::Error,
            >,
        >,
        secondary_res: Option<
            Result<
                ethercrab::TxRxResponse<ETHERCRAB_MAX_GROUP_SUBDEVICES, Option<u64>>,
                ethercrab::error::Error,
            >,
        >,
        wire_tx_scratch: &mut [u8; TX_PDO_BYTES * DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
        dc_offset_ns: i64,
    ) -> (GroupRingCycleReport, Option<u64>) {
        let mut served = [false; DOF_COUNT];
        let mut primary_served_count = 0usize;
        let mut primary_wkc = 0u16;
        let mut secondary_wkc = 0u16;
        let mut measured_dc_time: Option<u64> = None;
        let mut timed_out_ports = 0u8;

        match primary_res {
            Some(Ok(resp)) => {
                primary_wkc = resp.working_counter;
                measured_dc_time = resp.extra;
                if let Some(group) = self.primary.group.as_ref() {
                    let maindevice = self.primary.resources.maindevice();
                    for (slot_idx, subdevice) in group
                        .iter(maindevice)
                        .enumerate()
                        .take(ETHERCRAB_MAX_GROUP_SUBDEVICES)
                    {
                        let Some(joint) = self.primary.slot_joints[slot_idx] else {
                            continue;
                        };
                        let joint_idx = joint.index();
                        let is_op = resp
                            .subdevice_states
                            .get(slot_idx)
                            .is_some_and(|s| *s == SubDeviceState::Op);
                        if !is_op {
                            continue;
                        }
                        let inputs = subdevice.inputs_raw();
                        if inputs.len() >= TX_PDO_BYTES {
                            let tx_start = joint_idx * TX_PDO_BYTES;
                            wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES]
                                .copy_from_slice(&inputs[..TX_PDO_BYTES]);
                            if let Ok(decoded) = TxPdo::unpack_from_slice(
                                &wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                            ) {
                                rx_feedback[joint_idx] = decoded;
                                served[joint_idx] = true;
                                primary_served_count += 1;
                            }
                        }
                    }
                }
            }
            None => {
                timed_out_ports = timed_out_ports.saturating_add(1);
            }
            Some(Err(_)) => {}
        }

        match secondary_res {
            Some(Ok(resp)) => {
                secondary_wkc = resp.working_counter;
                if measured_dc_time.is_none() {
                    measured_dc_time = resp.extra;
                }
                if let Some(group) = self.secondary.group.as_ref() {
                    let maindevice = self.secondary.resources.maindevice();
                    for (slot_idx, subdevice) in group
                        .iter(maindevice)
                        .enumerate()
                        .take(ETHERCRAB_MAX_GROUP_SUBDEVICES)
                    {
                        let Some(joint) = self.secondary.slot_joints[slot_idx] else {
                            continue;
                        };
                        let joint_idx = joint.index();
                        if served[joint_idx] {
                            continue;
                        }
                        let is_op = resp
                            .subdevice_states
                            .get(slot_idx)
                            .is_some_and(|s| *s == SubDeviceState::Op);
                        if !is_op {
                            continue;
                        }
                        let inputs = subdevice.inputs_raw();
                        if inputs.len() >= TX_PDO_BYTES {
                            let tx_start = joint_idx * TX_PDO_BYTES;
                            wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES]
                                .copy_from_slice(&inputs[..TX_PDO_BYTES]);
                            if let Ok(decoded) = TxPdo::unpack_from_slice(
                                &wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                            ) {
                                rx_feedback[joint_idx] = decoded;
                                served[joint_idx] = true;
                            }
                        }
                    }
                }
            }
            None => {
                timed_out_ports = timed_out_ports.saturating_add(1);
            }
            Some(Err(_)) => {}
        }

        let served_count = served.iter().filter(|&&ok| ok).count();
        let report = reconcile_group_ring_cycle(
            self.group,
            primary_wkc,
            secondary_wkc,
            served_count,
            primary_served_count,
            dc_offset_ns,
            timed_out_ports,
        );
        (report, measured_dc_time)
    }
}

/// Transporte real de anel redundante EtherCAT em grupos duplos baseado em `ethercrab 0.7.1`,
/// gerenciando `upper_primary/upper_secondary` (18 DOF) e `lower_primary/lower_secondary` (15 DOF)
/// sem `tokio::runtime::Runtime`, com polling determinístico de 400 µs por porta e guarda RAII.
pub struct EtherCrabRedundantRing {
    config: EtherCrabHardwareConfig,
    upper: EtherCrabGroupPair,
    lower: EtherCrabGroupPair,
    wire_rx_scratch: [u8; RX_PDO_BYTES * DOF_COUNT],
    wire_tx_scratch: [u8; TX_PDO_BYTES * DOF_COUNT],
    upper_health: RingHealth,
    lower_health: RingHealth,
    last_health: RingHealth,
    last_dc_system_time_ns: Option<u64>,
}

impl EtherCrabRedundantRing {
    /// Inicializa o mestre EtherCrab nos dois pares lógicos de interfaces (`upper` 18 DOF e
    /// `lower` 15 DOF) sobre um único executor `tokio::runtime::Builder::new_current_thread()`,
    /// carregando a tabela fixa de station alias na inicialização dos grupos.
    pub fn connect(config: EtherCrabHardwareConfig) -> Result<Self, EtherCrabTransportError> {
        let ifaces = [
            ("upper_primary", config.upper_primary_interface.as_str()),
            ("upper_secondary", config.upper_secondary_interface.as_str()),
            ("lower_primary", config.lower_primary_interface.as_str()),
            ("lower_secondary", config.lower_secondary_interface.as_str()),
        ];
        for (label, name) in ifaces {
            if name.trim().is_empty() {
                return Err(EtherCrabTransportError::InvalidInterface(format!(
                    "interface {label} não pode ser vazia"
                )));
            }
        }
        for i in 0..ifaces.len() {
            for j in (i + 1)..ifaces.len() {
                if ifaces[i].1 == ifaces[j].1 {
                    return Err(EtherCrabTransportError::InvalidInterface(format!(
                        "interfaces {} e {} devem ser distintas ('{}')",
                        ifaces[i].0, ifaces[j].0, ifaces[i].1
                    )));
                }
            }
        }

        let alias_table = StationAliasTable::from_actuator_map(&ActuatorMap::humanoid_33dof());
        let upper_primary = Self::init_port(
            &config.upper_primary_interface,
            &config,
            ActuatorGroup::UpperBody,
            &alias_table,
        )?;
        let upper_secondary = Self::init_port(
            &config.upper_secondary_interface,
            &config,
            ActuatorGroup::UpperBody,
            &alias_table,
        )?;
        let lower_primary = Self::init_port(
            &config.lower_primary_interface,
            &config,
            ActuatorGroup::LowerBody,
            &alias_table,
        )?;
        let lower_secondary = Self::init_port(
            &config.lower_secondary_interface,
            &config,
            ActuatorGroup::LowerBody,
            &alias_table,
        )?;

        Ok(Self {
            config,
            upper: EtherCrabGroupPair {
                group: ActuatorGroup::UpperBody,
                primary: upper_primary,
                secondary: upper_secondary,
            },
            lower: EtherCrabGroupPair {
                group: ActuatorGroup::LowerBody,
                primary: lower_primary,
                secondary: lower_secondary,
            },
            wire_rx_scratch: [0u8; RX_PDO_BYTES * DOF_COUNT],
            wire_tx_scratch: [0u8; TX_PDO_BYTES * DOF_COUNT],
            upper_health: RingHealth::Healthy,
            lower_health: RingHealth::Healthy,
            last_health: RingHealth::Healthy,
            last_dc_system_time_ns: None,
        })
    }

    fn init_port(
        interface: &str,
        config: &EtherCrabHardwareConfig,
        expected_group: ActuatorGroup,
        alias_table: &StationAliasTable,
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
                .init_single_group::<ETHERCRAB_MAX_GROUP_SUBDEVICES, ETHERCRAB_MAX_GROUP_PDI>(
                    ethercat_now,
                ),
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

        let group = poll_with_deadline(pre_op.into_op(maindevice), init_deadline, false)
            .ok_or_else(|| EtherCrabTransportError::EtherCrabInit {
                interface: interface.to_string(),
                message: "timeout na transição para Operational".into(),
            })?
            .map_err(|err| EtherCrabTransportError::EtherCrabInit {
                interface: interface.to_string(),
                message: format!("transição para Operational falhou: {err:?}"),
            })?;

        // Constrói tabela fixa `slot -> JointId` usando station alias (`alias_address` ou `configured_address`).
        let mut slot_joints = [None; ETHERCRAB_MAX_GROUP_SUBDEVICES];
        for (slot_idx, subdevice) in group
            .iter(maindevice)
            .enumerate()
            .take(ETHERCRAB_MAX_GROUP_SUBDEVICES)
        {
            let addr = if subdevice.alias_address() != 0 {
                subdevice.alias_address()
            } else {
                subdevice.configured_address()
            };
            slot_joints[slot_idx] = alias_table.resolve_for_group(addr, expected_group);
        }

        Ok(EtherCrabPort {
            interface: interface.to_string(),
            group: Some(group),
            slot_joints,
            resources,
        })
    }

    /// Configuração de hardware associada a este transporte.
    pub fn config(&self) -> &EtherCrabHardwareConfig {
        &self.config
    }

    /// Nomes das quatro interfaces Linux vinculadas
    /// `(upper_primary, upper_secondary, lower_primary, lower_secondary)`.
    pub fn interfaces(&self) -> (&str, &str, &str, &str) {
        (
            &self.upper.primary.interface,
            &self.upper.secondary.interface,
            &self.lower.primary.interface,
            &self.lower.secondary.interface,
        )
    }

    fn execute_dual_ring_pdo(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> RingCycleReport {
        // 1. Empacota os 33 RxPDO no buffer pré-alocado sem alocações no heap.
        for (idx, cmd) in tx_commands.iter().enumerate() {
            let start = idx * RX_PDO_BYTES;
            cmd.pack_to_slice_unchecked(&mut self.wire_rx_scratch[start..start + RX_PDO_BYTES]);
        }

        // 2. Escreve saídas PDI nos dois grupos (18 DOF upper e 15 DOF lower) via station alias.
        self.upper.write_outputs(&self.wire_rx_scratch);
        self.lower.write_outputs(&self.wire_rx_scratch);

        // 3. Dispara polling determinístico nos dois pares de portas com prazo explícito de 400 µs.
        let pdu_deadline = Duration::from_micros(self.config.pdu_timeout_us.max(50));
        let (up_res, us_res) = match (
            self.upper.primary.group.as_ref(),
            self.upper.secondary.group.as_ref(),
        ) {
            (Some(up_group), Some(us_group)) => {
                let up_md = self.upper.primary.resources.maindevice();
                let us_md = self.upper.secondary.resources.maindevice();
                poll_pair_with_deadline(
                    up_group.tx_rx_sync_system_time(up_md),
                    us_group.tx_rx_sync_system_time(us_md),
                    pdu_deadline,
                )
            }
            _ => (None, None),
        };
        let (lp_res, ls_res) = match (
            self.lower.primary.group.as_ref(),
            self.lower.secondary.group.as_ref(),
        ) {
            (Some(lp_group), Some(ls_group)) => {
                let lp_md = self.lower.primary.resources.maindevice();
                let ls_md = self.lower.secondary.resources.maindevice();
                poll_pair_with_deadline(
                    lp_group.tx_rx_sync_system_time(lp_md),
                    ls_group.tx_rx_sync_system_time(ls_md),
                    pdu_deadline,
                )
            }
            _ => (None, None),
        };

        // 4. Decodifica TxPDO reais e reconcilia WKC de forma independente para cada grupo.
        let (mut upper_report, upper_dc) = self.upper.decode_and_reconcile(
            up_res,
            us_res,
            &mut self.wire_tx_scratch,
            rx_feedback,
            0,
        );
        let (mut lower_report, lower_dc) = self.lower.decode_and_reconcile(
            lp_res,
            ls_res,
            &mut self.wire_tx_scratch,
            rx_feedback,
            0,
        );

        let dc_offset_ns = self.compute_measured_dc_offset_ns(upper_dc.or(lower_dc));
        upper_report.dc_offset_ns = dc_offset_ns;
        lower_report.dc_offset_ns = dc_offset_ns;
        self.upper_health = upper_report.health;
        self.lower_health = lower_report.health;

        let report = reconcile_dual_group_ring_cycle(cycle_seq, upper_report, lower_report);
        self.last_health = report.health;
        report
    }

    fn execute_group_sdo(&mut self, request: &SdoRequest) -> SdoResponse {
        let target_joint = request.address.joint;
        let index = request.address.index;
        let subindex = request.address.subindex;
        let pair = match target_joint.group() {
            ActuatorGroup::UpperBody => &self.upper,
            ActuatorGroup::LowerBody => &self.lower,
        };

        let primary_md = pair.primary.resources.maindevice();
        let secondary_md = pair.secondary.resources.maindevice();
        let subdevice_opt = pair
            .primary
            .slot_joints
            .iter()
            .position(|j| *j == Some(target_joint))
            .and_then(|slot_idx| {
                pair.primary
                    .group
                    .as_ref()
                    .and_then(|g| g.subdevice(primary_md, slot_idx).ok())
            })
            .or_else(|| {
                pair.secondary
                    .slot_joints
                    .iter()
                    .position(|j| *j == Some(target_joint))
                    .and_then(|slot_idx| {
                        pair.secondary
                            .group
                            .as_ref()
                            .and_then(|g| g.subdevice(secondary_md, slot_idx).ok())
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

/// Alias compatível para o transporte determinístico de anel duplo EtherCrab.
pub type EtherCrabDualRing = EtherCrabRedundantRing;

impl DualRingTransport for EtherCrabRedundantRing {
    fn exchange_domain_pdo(
        &mut self,
        domain: RingDomain,
        cycle_seq: u64,
        tx_commands: &[RxPdo],
        rx_feedback: &mut [TxPdo],
    ) -> RingCycleReport {
        let offset = domain.global_offset();
        let dof_count = domain.dof_count();
        for (local_idx, cmd) in tx_commands.iter().enumerate().take(dof_count) {
            let start = (offset + local_idx) * RX_PDO_BYTES;
            cmd.pack_to_slice_unchecked(&mut self.wire_rx_scratch[start..start + RX_PDO_BYTES]);
        }

        let pdu_deadline = Duration::from_micros(self.config.pdu_timeout_us.max(50));
        let mut full_feedback = [TxPdo::default(); DOF_COUNT];
        let (mut group_report, dc_time) = match domain {
            RingDomain::UpperBody => {
                self.upper.write_outputs(&self.wire_rx_scratch);
                let (p_res, s_res) = match (
                    self.upper.primary.group.as_ref(),
                    self.upper.secondary.group.as_ref(),
                ) {
                    (Some(pg), Some(sg)) => poll_pair_with_deadline(
                        pg.tx_rx_sync_system_time(self.upper.primary.resources.maindevice()),
                        sg.tx_rx_sync_system_time(self.upper.secondary.resources.maindevice()),
                        pdu_deadline,
                    ),
                    _ => (None, None),
                };
                self.upper.decode_and_reconcile(
                    p_res,
                    s_res,
                    &mut self.wire_tx_scratch,
                    &mut full_feedback,
                    0,
                )
            }
            RingDomain::LowerBody => {
                self.lower.write_outputs(&self.wire_rx_scratch);
                let (p_res, s_res) = match (
                    self.lower.primary.group.as_ref(),
                    self.lower.secondary.group.as_ref(),
                ) {
                    (Some(pg), Some(sg)) => poll_pair_with_deadline(
                        pg.tx_rx_sync_system_time(self.lower.primary.resources.maindevice()),
                        sg.tx_rx_sync_system_time(self.lower.secondary.resources.maindevice()),
                        pdu_deadline,
                    ),
                    _ => (None, None),
                };
                self.lower.decode_and_reconcile(
                    p_res,
                    s_res,
                    &mut self.wire_tx_scratch,
                    &mut full_feedback,
                    0,
                )
            }
        };

        let copy_len = rx_feedback.len().min(dof_count);
        rx_feedback[..copy_len].copy_from_slice(&full_feedback[offset..offset + copy_len]);
        let dc_offset_ns = self.compute_measured_dc_offset_ns(dc_time);
        group_report.dc_offset_ns = dc_offset_ns;

        match domain {
            RingDomain::UpperBody => {
                self.upper_health = group_report.health;
                RingCycleReport {
                    cycle_seq,
                    primary_wkc: group_report.primary_wkc,
                    secondary_wkc: group_report.secondary_wkc,
                    reconciled_wkc: group_report.reconciled_wkc,
                    expected_wkc: group_report.expected_wkc,
                    health: group_report.health,
                    bidirectional_active: group_report.bidirectional_active,
                    dc_offset_ns,
                    upper: group_report,
                    lower: GroupRingCycleReport::initial(ActuatorGroup::LowerBody),
                }
            }
            RingDomain::LowerBody => {
                self.lower_health = group_report.health;
                RingCycleReport {
                    cycle_seq,
                    primary_wkc: group_report.primary_wkc,
                    secondary_wkc: group_report.secondary_wkc,
                    reconciled_wkc: group_report.reconciled_wkc,
                    expected_wkc: group_report.expected_wkc,
                    health: group_report.health,
                    bidirectional_active: group_report.bidirectional_active,
                    dc_offset_ns,
                    upper: GroupRingCycleReport::initial(ActuatorGroup::UpperBody),
                    lower: group_report,
                }
            }
        }
    }

    fn domain_health(&self, domain: RingDomain) -> RingHealth {
        match domain {
            RingDomain::UpperBody => self.upper_health,
            RingDomain::LowerBody => self.lower_health,
        }
    }
}

impl RedundantRingTransport for EtherCrabRedundantRing {
    fn exchange_pdo_ring(
        &mut self,
        cycle_seq: u64,
        tx_commands: &[RxPdo; DOF_COUNT],
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> RingCycleReport {
        self.execute_dual_ring_pdo(cycle_seq, tx_commands, rx_feedback)
    }

    fn execute_sdo(&mut self, request: &SdoRequest) -> SdoResponse {
        self.execute_group_sdo(request)
    }

    fn ring_health(&self) -> RingHealth {
        self.last_health
    }

    fn transport_mode(&self) -> TransportMode {
        TransportMode::EtherCrabHardware
    }
}

/// Estado interno de um servo-drive CiA 402 virtual no simulador de anel em memória.
#[cfg(any(test, feature = "sim-test-only"))]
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

#[cfg(any(test, feature = "sim-test-only"))]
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

/// Simulador determinístico em memória de dois anéis redundantes EtherCAT independentes:
/// - Grupo superior (`ActuatorGroup::UpperBody`): 18 drives (station aliases `1..=18`, 19 segmentos `0..=18`)
/// - Grupo inferior (`ActuatorGroup::LowerBody`): 15 drives (station aliases `19..=33`, 16 segmentos `0..=15`)
#[cfg(any(test, feature = "sim-test-only"))]
pub struct InMemoryRedundantRing {
    drives: [VirtualCia402Drive; DOF_COUNT],
    /// Station aliases configurados nos 18 drives do grupo superior (`1..=18`).
    upper_aliases: [u16; UPPER_DOF_COUNT],
    /// Station aliases configurados nos 15 drives do grupo inferior (`19..=33`).
    lower_aliases: [u16; LOWER_DOF_COUNT],
    /// Tabela fixa `station_alias -> JointId` usada na reconciliação primária e secundária.
    alias_table: StationAliasTable,
    /// `true` indica cabo íntegro no segmento `0..=18` do anel superior.
    upper_cable_intact: [bool; UPPER_DOF_COUNT + 1],
    /// `true` indica cabo íntegro no segmento `0..=15` do anel inferior.
    lower_cable_intact: [bool; LOWER_DOF_COUNT + 1],
    /// Buffers pré-alocados de serialização `ethercrab-wire` (zero alocação no laço RT).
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
    /// Cria dois anéis redundantes simulados (18 DOF superior + 15 DOF inferior) íntegros.
    pub fn new() -> Self {
        let actuator_map = ActuatorMap::humanoid_33dof();
        let alias_table = StationAliasTable::from_actuator_map(&actuator_map);
        let drives = core::array::from_fn(|i| VirtualCia402Drive::new(JointId::ALL[i]));
        let upper_aliases = core::array::from_fn(|i| actuator_map.upper_body()[i].station_alias);
        let lower_aliases = core::array::from_fn(|i| actuator_map.lower_body()[i].station_alias);
        Self {
            drives,
            upper_aliases,
            lower_aliases,
            alias_table,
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

    /// Injeta ruptura física de cabo em um segmento específico do grupo superior (`0..=18`)
    /// ou inferior (`0..=15`) sem afetar o outro grupo.
    pub fn inject_group_cable_break(&mut self, group: ActuatorGroup, segment: usize) {
        match group {
            ActuatorGroup::UpperBody => {
                if segment < self.upper_cable_intact.len() {
                    self.upper_cable_intact[segment] = false;
                }
            }
            ActuatorGroup::LowerBody => {
                if segment < self.lower_cable_intact.len() {
                    self.lower_cable_intact[segment] = false;
                }
            }
        }
    }

    /// Restaura a integridade física de um segmento de cabo no grupo informado.
    pub fn repair_group_cable(&mut self, group: ActuatorGroup, segment: usize) {
        match group {
            ActuatorGroup::UpperBody => {
                if segment < self.upper_cable_intact.len() {
                    self.upper_cable_intact[segment] = true;
                }
            }
            ActuatorGroup::LowerBody => {
                if segment < self.lower_cable_intact.len() {
                    self.lower_cable_intact[segment] = true;
                }
            }
        }
    }

    /// Injeta ruptura física de cabo em um domínio específico (`UpperBody` ou `LowerBody`).
    pub fn inject_domain_cable_break(&mut self, domain: RingDomain, segment: usize) {
        self.inject_group_cable_break(domain.actuator_group(), segment);
    }

    /// Restaura a integridade física de um segmento de cabo no domínio informado.
    pub fn repair_domain_cable(&mut self, domain: RingDomain, segment: usize) {
        self.repair_group_cable(domain.actuator_group(), segment);
    }

    /// Injeta ruptura física de cabo usando índice unificado (`0..=18` no grupo superior,
    /// `19..=33` mapeado para segmentos `1..=15` do grupo inferior).
    pub fn inject_cable_break(&mut self, segment: usize) {
        if segment <= UPPER_DOF_COUNT {
            self.inject_group_cable_break(ActuatorGroup::UpperBody, segment);
        } else {
            self.inject_group_cable_break(ActuatorGroup::LowerBody, segment - UPPER_DOF_COUNT);
        }
    }

    /// Restaura a integridade física de um segmento de cabo previamente rompido.
    pub fn repair_cable(&mut self, segment: usize) {
        if segment <= UPPER_DOF_COUNT {
            self.repair_group_cable(ActuatorGroup::UpperBody, segment);
        } else {
            self.repair_group_cable(ActuatorGroup::LowerBody, segment - UPPER_DOF_COUNT);
        }
    }

    /// Restaura todos os segmentos de cabo de ambos os grupos.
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

    /// Retorna se todos os escravos de um domínio específico permaneceram no estado AL `Operational`.
    pub fn domain_drives_al_operational(&self, domain: RingDomain) -> bool {
        let offset = domain.global_offset();
        let len = domain.dof_count();
        self.drives[offset..offset + len]
            .iter()
            .all(|d| d.operational_al_state)
    }

    /// Retorna a tabela fixa de station alias usada na resolução de juntas.
    pub fn alias_table(&self) -> &StationAliasTable {
        &self.alias_table
    }

    fn group_primary_reachable(cables: &[bool], dof_count: usize) -> usize {
        let mut count = 0;
        for &intact in cables.iter().take(dof_count) {
            if !intact {
                break;
            }
            count += 1;
        }
        count
    }

    fn group_secondary_reachable(cables: &[bool], dof_count: usize) -> usize {
        let mut count = 0;
        for step in 0..dof_count {
            let segment = dof_count - step;
            if !cables[segment] {
                break;
            }
            count += 1;
        }
        count
    }

    fn exchange_group_ring(
        &mut self,
        group: ActuatorGroup,
        cycle_seq: u64,
        rx_feedback: &mut [TxPdo; DOF_COUNT],
    ) -> GroupRingCycleReport {
        let (aliases, cables, dof_count): (&[u16], &[bool], usize) = match group {
            ActuatorGroup::UpperBody => (
                &self.upper_aliases,
                &self.upper_cable_intact,
                UPPER_DOF_COUNT,
            ),
            ActuatorGroup::LowerBody => (
                &self.lower_aliases,
                &self.lower_cable_intact,
                LOWER_DOF_COUNT,
            ),
        };

        let primary_count = Self::group_primary_reachable(cables, dof_count);
        let secondary_count = Self::group_secondary_reachable(cables, dof_count);
        let ring_closed = cables.iter().all(|&ok| ok);

        let mut served = [false; DOF_COUNT];
        let mut primary_served_count = 0usize;
        let mut primary_wkc: u16 = 0;
        let mut secondary_wkc: u16 = 0;

        // 1. Porta primária: percorre ordem física direta resolvendo cada escravo por station_alias.
        for &alias in aliases.iter().take(primary_count) {
            let Some(joint) = self.alias_table.resolve_for_group(alias, group) else {
                continue;
            };
            let idx = joint.index();
            let start = idx * RX_PDO_BYTES;
            let cmd = RxPdo::unpack_from_slice(&self.wire_rx_scratch[start..start + RX_PDO_BYTES])
                .expect("quadro RxPdo pré-validado");
            let tx = self.drives[idx].apply_rx_pdo(cmd, 0.001);
            let tx_start = idx * TX_PDO_BYTES;
            tx.pack_to_slice_unchecked(
                &mut self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
            );
            rx_feedback[idx] =
                TxPdo::unpack_from_slice(&self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES])
                    .expect("quadro TxPdo pré-validado");
            served[idx] = true;
            primary_served_count += 1;
            primary_wkc = primary_wkc.saturating_add(WKC_PER_SLAVE);
        }

        // 2. Porta secundária: percorre ordem física oposta resolvendo via tabela fixa de station_alias.
        for &alias in aliases.iter().rev().take(secondary_count) {
            let Some(joint) = self.alias_table.resolve_for_group(alias, group) else {
                continue;
            };
            let idx = joint.index();
            secondary_wkc = secondary_wkc.saturating_add(WKC_PER_SLAVE);
            if !served[idx] {
                let start = idx * RX_PDO_BYTES;
                let cmd =
                    RxPdo::unpack_from_slice(&self.wire_rx_scratch[start..start + RX_PDO_BYTES])
                        .expect("quadro RxPdo pré-validado");
                let tx = self.drives[idx].apply_rx_pdo(cmd, 0.001);
                let tx_start = idx * TX_PDO_BYTES;
                tx.pack_to_slice_unchecked(
                    &mut self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                );
                rx_feedback[idx] = TxPdo::unpack_from_slice(
                    &self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                )
                .expect("quadro TxPdo pré-validado");
                served[idx] = true;
            }
        }

        let served_count = served.iter().filter(|&&ok| ok).count();
        let bidirectional_active = !ring_closed && served_count == dof_count;
        let dc_offset_ns = if bidirectional_active {
            1_850 + ((cycle_seq % 7) as i64) * 120
        } else {
            650 + ((cycle_seq % 5) as i64) * 80
        };

        let report = reconcile_group_ring_cycle(
            group,
            primary_wkc,
            secondary_wkc,
            served_count,
            primary_served_count,
            dc_offset_ns,
            0,
        );

        if matches!(report.health, RingHealth::DoubleBreakFault { .. }) {
            for &alias in aliases {
                if let Some(joint) = self.alias_table.resolve_for_group(alias, group) {
                    if !served[joint.index()] {
                        self.drives[joint.index()].operational_al_state = false;
                    }
                }
            }
        }

        report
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
        let offset = domain.global_offset();
        let dof_count = domain.dof_count();
        for (local_idx, cmd) in tx_commands.iter().enumerate().take(dof_count) {
            let start = (offset + local_idx) * RX_PDO_BYTES;
            cmd.pack_to_slice_unchecked(&mut self.wire_rx_scratch[start..start + RX_PDO_BYTES]);
        }
        let mut full_feedback = [TxPdo::default(); DOF_COUNT];
        let group_report =
            self.exchange_group_ring(domain.actuator_group(), cycle_seq, &mut full_feedback);
        let copy_len = rx_feedback.len().min(dof_count);
        rx_feedback[..copy_len].copy_from_slice(&full_feedback[offset..offset + copy_len]);
        match domain {
            RingDomain::UpperBody => {
                self.upper_health = group_report.health;
                RingCycleReport {
                    cycle_seq,
                    primary_wkc: group_report.primary_wkc,
                    secondary_wkc: group_report.secondary_wkc,
                    reconciled_wkc: group_report.reconciled_wkc,
                    expected_wkc: group_report.expected_wkc,
                    health: group_report.health,
                    bidirectional_active: group_report.bidirectional_active,
                    dc_offset_ns: group_report.dc_offset_ns,
                    upper: group_report,
                    lower: GroupRingCycleReport::initial(ActuatorGroup::LowerBody),
                }
            }
            RingDomain::LowerBody => {
                self.lower_health = group_report.health;
                RingCycleReport {
                    cycle_seq,
                    primary_wkc: group_report.primary_wkc,
                    secondary_wkc: group_report.secondary_wkc,
                    reconciled_wkc: group_report.reconciled_wkc,
                    expected_wkc: group_report.expected_wkc,
                    health: group_report.health,
                    bidirectional_active: group_report.bidirectional_active,
                    dc_offset_ns: group_report.dc_offset_ns,
                    upper: GroupRingCycleReport::initial(ActuatorGroup::UpperBody),
                    lower: group_report,
                }
            }
        }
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
        // 1. Empacota todos os 33 RxPDO no buffer pré-alocado compatível com ethercrab-wire.
        for (i, cmd) in tx_commands.iter().enumerate() {
            let start = i * RX_PDO_BYTES;
            cmd.pack_to_slice_unchecked(&mut self.wire_rx_scratch[start..start + RX_PDO_BYTES]);
        }

        // 2. Executa os dois grupos independentes (18 DOF superior e 15 DOF inferior).
        let upper = self.exchange_group_ring(ActuatorGroup::UpperBody, cycle_seq, rx_feedback);
        let lower = self.exchange_group_ring(ActuatorGroup::LowerBody, cycle_seq, rx_feedback);
        self.upper_health = upper.health;
        self.lower_health = lower.health;

        let report = reconcile_dual_group_ring_cycle(cycle_seq, upper, lower);
        self.last_health = report.health;
        report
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
        let idx = joint.index();
        let (local_idx, dof_count, cables) = match joint.group() {
            ActuatorGroup::UpperBody => (idx, UPPER_DOF_COUNT, self.upper_cable_intact.as_slice()),
            ActuatorGroup::LowerBody => (
                idx - UPPER_DOF_COUNT,
                LOWER_DOF_COUNT,
                self.lower_cable_intact.as_slice(),
            ),
        };
        let primary_count = Self::group_primary_reachable(cables, dof_count);
        let secondary_count = Self::group_secondary_reachable(cables, dof_count);
        let reachable =
            local_idx < primary_count || local_idx >= dof_count.saturating_sub(secondary_count);

        if !reachable {
            return SdoResponse {
                request_id: request.request_id,
                address: request.address,
                result: Err(SdoError::SlaveUnreachable),
            };
        }

        let spec = *self.actuator_map.spec(joint);
        let drive = &mut self.drives[joint.index()];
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
        TransportMode::InMemorySimulation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconcile_ring_cycle_classifies_healthy_degraded_and_double_break() {
        let healthy = reconcile_ring_cycle(1, EXPECTED_RING_WKC, EXPECTED_RING_WKC, 33, 33, -420);
        assert_eq!(healthy.health, RingHealth::Healthy);
        assert!(!healthy.bidirectional_active);
        assert_eq!(healthy.reconciled_wkc, EXPECTED_RING_WKC);
        assert_eq!(healthy.dc_offset_ns, -420);

        let degraded = reconcile_ring_cycle(2, 54, 45, 33, 18, 1_250);
        assert_eq!(
            degraded.health,
            RingHealth::DegradedSingleBreak {
                break_after_slave: Some(17),
                primary_wkc: 54,
                secondary_wkc: 45,
            }
        );
        assert!(degraded.bidirectional_active);
        assert_eq!(degraded.reconciled_wkc, EXPECTED_RING_WKC);
        assert_eq!(degraded.dc_offset_ns, 1_250);

        let double_break = reconcile_ring_cycle(3, 12, 39, 17, 4, 3_500);
        assert_eq!(
            double_break.health,
            RingHealth::DoubleBreakFault {
                reconciled_wkc: 51,
                expected_wkc: EXPECTED_RING_WKC,
            }
        );
        assert!(!double_break.bidirectional_active);
    }

    #[test]
    fn ethercrab_connect_rejects_invalid_or_duplicate_interfaces() {
        let dup = EtherCrabHardwareConfig::default_1khz_dual_group("eth0", "eth0", "eth2", "eth3");
        assert!(matches!(
            EtherCrabRedundantRing::connect(dup),
            Err(EtherCrabTransportError::InvalidInterface(_))
        ));

        let empty = EtherCrabHardwareConfig::default_1khz_dual_group("", "eth1", "eth2", "eth3");
        assert!(matches!(
            EtherCrabRedundantRing::connect(empty),
            Err(EtherCrabTransportError::InvalidInterface(_))
        ));

        let nonexistent = EtherCrabHardwareConfig::default_1khz_dual_group(
            "arkhe_nonexistent_up0",
            "arkhe_nonexistent_us1",
            "arkhe_nonexistent_lp2",
            "arkhe_nonexistent_ls3",
        );
        assert_eq!(nonexistent.pdu_timeout_us, DEFAULT_PDU_TIMEOUT_US);
        assert_eq!(nonexistent.pdu_timeout_us, 400);
        assert_eq!(
            nonexistent.ethercrab_timeouts().pdu,
            Duration::from_micros(400)
        );
        assert!(matches!(
            EtherCrabRedundantRing::connect(nonexistent),
            Err(EtherCrabTransportError::InterfaceBind { .. })
        ));
        assert_eq!(
            active_ethercrab_storage_allocations(),
            0,
            "falha de inicialização deve liberar PduStorage via RAII sem vazamento"
        );
    }

    #[test]
    fn deterministic_poll_enforces_400us_pdu_timeout_without_tokio() {
        let timeout = Duration::from_micros(DEFAULT_PDU_TIMEOUT_US);
        assert_eq!(timeout, Duration::from_micros(400));

        let started = Instant::now();
        let single: Option<()> = poll_with_deadline(std::future::pending::<()>(), timeout, true);
        assert!(single.is_none(), "future pendente deve expirar em 400 µs");
        assert!(
            started.elapsed() < Duration::from_millis(20),
            "timeout determinístico de 400 µs não deve bloquear o laço de tempo real"
        );

        let pair_started = Instant::now();
        let (p1, p2) = poll_pair_with_deadline(
            std::future::ready(42u16),
            std::future::pending::<u16>(),
            timeout,
        );
        assert_eq!(p1, Some(42));
        assert_eq!(p2, None);
        assert!(
            pair_started.elapsed() < Duration::from_millis(20),
            "poll_pair_with_deadline deve respeitar o prazo de 400 µs"
        );
    }
}
