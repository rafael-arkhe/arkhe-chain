//! Topologia de anel redundante EtherCAT com envio simultâneo nas portas
//! primária e secundária, reconciliação do Working Counter (WKC) por ciclo
//! e modo de simulação em memória para testes de injeção de falha em CI.

use crate::actuators::{
    ActuatorGroup, ActuatorMap, JointId, DOF_COUNT, LOWER_DOF_COUNT, UPPER_DOF_COUNT,
};
use crate::cia402::{Cia402State, RxPdo, TxPdo, RX_PDO_BYTES, TX_PDO_BYTES};
use crate::sdo::{
    coe_index, SdoAddress, SdoError, SdoOperation, SdoRequest, SdoResponse, SdoValue,
};
use ethercrab::std::{ethercat_now, tx_rx_task};
use ethercrab::subdevice_group::Op;
use ethercrab::{
    DefaultLock, MainDevice, MainDeviceConfig, PduStorage, RetryBehaviour, SubDeviceGroup,
    SubDeviceState, Timeouts,
};
use ethercrab_wire::{EtherCrabWireRead, EtherCrabWireWrite};
use serde::{Deserialize, Serialize};
use std::time::Duration;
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
    /// Simulação determinística em memória (requer opt-in explícito `--simulate` + `dev-sim`).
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

/// Configuração de hardware real baseada em `ethercrab` para um par de interfaces Linux `PREEMPT_RT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtherCrabHardwareConfig {
    pub primary_interface: String,
    pub secondary_interface: String,
    pub cycle_period_us: u64,
    pub max_jitter_us: u64,
    pub pdu_timeout_us: u64,
}

impl EtherCrabHardwareConfig {
    /// Perfil padrão para barramento humanóide a 1 kHz com jitter alvo < 100 µs e prazo PDU de 400 µs.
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

    /// Constrói `ethercrab::Timeouts` aderente ao orçamento de tempo real (prazo PDU de 400 µs).
    pub fn ethercrab_timeouts(&self) -> Timeouts {
        Timeouts {
            state_transition: Duration::from_secs(5),
            pdu: Duration::from_micros(self.pdu_timeout_us.clamp(50, 900)),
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
    pub upper: EtherCrabHardwareConfig,
    pub lower: EtherCrabHardwareConfig,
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
            upper: EtherCrabHardwareConfig::default_1khz(upper_primary, upper_secondary),
            lower: EtherCrabHardwareConfig::default_1khz(lower_primary, lower_secondary),
        }
    }

    /// Valida que todas as quatro interfaces são não vazias e mutuamente distintas.
    pub fn validate(&self) -> Result<(), EtherCrabTransportError> {
        let ifaces = [
            ("upper.primary", self.upper.primary_interface.trim()),
            ("upper.secondary", self.upper.secondary_interface.trim()),
            ("lower.primary", self.lower.primary_interface.trim()),
            ("lower.secondary", self.lower.secondary_interface.trim()),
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

/// Reconcilia WKC, saúde do anel e desvio de Distributed Clocks para um domínio específico
/// (`UpperBody`: 18 DOF / WKC 54; `LowerBody`: 15 DOF / WKC 45).
#[allow(clippy::too_many_arguments)]
pub fn reconcile_domain_ring_cycle(
    domain: RingDomain,
    cycle_seq: u64,
    primary_wkc: u16,
    secondary_wkc: u16,
    served_count: usize,
    primary_served_count: usize,
    dc_offset_ns: i64,
) -> RingCycleReport {
    let dof_count = domain.dof_count();
    let expected_wkc = domain.expected_wkc();
    let reconciled_wkc = (served_count as u16).saturating_mul(WKC_PER_SLAVE);
    let primary_full = primary_wkc >= expected_wkc && primary_served_count == dof_count;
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
    }
}

/// Capacidade de quadros simultâneos no buffer estático `PduStorage` do EtherCrab.
const ETHERCRAB_MAX_FRAMES: usize = 16;
/// Tamanho máximo de payload PDU por quadro Ethernet.
const ETHERCRAB_MAX_PDU_DATA: usize = PduStorage::element_size(1100);
/// Limite superior de subdispositivos no grupo EtherCrab (>= 33 DOF).
const ETHERCRAB_MAX_SUBDEVICES: usize = 64;
/// Tamanho máximo da Process Data Image (>= 33 * (15 + 20) = 1155 bytes).
const ETHERCRAB_MAX_PDI: usize = 2048;

struct EtherCrabPort {
    interface: String,
    maindevice: &'static MainDevice<'static>,
    group: SubDeviceGroup<ETHERCRAB_MAX_SUBDEVICES, ETHERCRAB_MAX_PDI, DefaultLock, Op>,
    tx_rx_handle: tokio::task::JoinHandle<()>,
}

impl Drop for EtherCrabPort {
    fn drop(&mut self) {
        self.tx_rx_handle.abort();
    }
}

/// Transporte real de anel redundante EtherCAT baseado em `ethercrab 0.7.1`,
/// operando duas interfaces Ethernet Linux com laços TX/RX independentes,
/// reconciliação real de Working Counter (WKC) e leitura real de Distributed Clocks.
pub struct EtherCrabRedundantRing {
    config: EtherCrabHardwareConfig,
    runtime: tokio::runtime::Runtime,
    primary: EtherCrabPort,
    secondary: EtherCrabPort,
    wire_rx_scratch: [u8; RX_PDO_BYTES * DOF_COUNT],
    wire_tx_scratch: [u8; TX_PDO_BYTES * DOF_COUNT],
    last_health: RingHealth,
    last_dc_system_time_ns: Option<u64>,
}

impl EtherCrabRedundantRing {
    /// Inicializa o mestre EtherCrab nas interfaces primária e secundária configuradas,
    /// descobre os subdispositivos e transita ambos os ramos para o estado AL `Operational`.
    pub fn connect(config: EtherCrabHardwareConfig) -> Result<Self, EtherCrabTransportError> {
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

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("arkhe-ethercrab-io")
            .enable_all()
            .build()
            .map_err(EtherCrabTransportError::RuntimeInit)?;

        let primary = Self::init_port(&runtime, &config.primary_interface, &config)?;
        let secondary = Self::init_port(&runtime, &config.secondary_interface, &config)?;

        Ok(Self {
            config,
            runtime,
            primary,
            secondary,
            wire_rx_scratch: [0u8; RX_PDO_BYTES * DOF_COUNT],
            wire_tx_scratch: [0u8; TX_PDO_BYTES * DOF_COUNT],
            last_health: RingHealth::Healthy,
            last_dc_system_time_ns: None,
        })
    }

    fn init_port(
        runtime: &tokio::runtime::Runtime,
        interface: &str,
        config: &EtherCrabHardwareConfig,
    ) -> Result<EtherCrabPort, EtherCrabTransportError> {
        let storage: &'static PduStorage<ETHERCRAB_MAX_FRAMES, ETHERCRAB_MAX_PDU_DATA> =
            Box::leak(Box::new(PduStorage::new()));
        let (tx, rx, pdu_loop) =
            storage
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

        let tx_rx_handle = runtime.spawn(async move {
            let _ = tx_rx_future.await;
        });

        let maindevice: &'static MainDevice<'static> = Box::leak(Box::new(MainDevice::new(
            pdu_loop,
            config.ethercrab_timeouts(),
            config.ethercrab_main_device_config(),
        )));

        let group = runtime
            .block_on(async {
                let pre_op = maindevice
                    .init_single_group::<ETHERCRAB_MAX_SUBDEVICES, ETHERCRAB_MAX_PDI>(ethercat_now)
                    .await
                    .map_err(|err| EtherCrabTransportError::EtherCrabInit {
                        interface: interface.to_string(),
                        message: format!("init_single_group falhou: {err:?}"),
                    })?;

                pre_op.into_op(maindevice).await.map_err(|err| {
                    EtherCrabTransportError::EtherCrabInit {
                        interface: interface.to_string(),
                        message: format!("transição para Operational falhou: {err:?}"),
                    }
                })
            })
            .inspect_err(|_| {
                tx_rx_handle.abort();
            })?;

        Ok(EtherCrabPort {
            interface: interface.to_string(),
            maindevice,
            group,
            tx_rx_handle,
        })
    }

    /// Configuração de hardware associada a este transporte.
    pub fn config(&self) -> &EtherCrabHardwareConfig {
        &self.config
    }

    /// Nomes das interfaces Linux vinculadas `(primária, secundária)`.
    pub fn interfaces(&self) -> (&str, &str) {
        (&self.primary.interface, &self.secondary.interface)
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
        // 1. Empacota todos os 33 RxPDO no buffer pré-alocado sem alocações no heap.
        for (i, cmd) in tx_commands.iter().enumerate() {
            let start = i * RX_PDO_BYTES;
            cmd.pack_to_slice_unchecked(&mut self.wire_rx_scratch[start..start + RX_PDO_BYTES]);
        }

        // 2. Escreve saídas PDI na porta primária (ordem direta 0..DOF_COUNT).
        for (idx, subdevice) in self
            .primary
            .group
            .iter(self.primary.maindevice)
            .enumerate()
            .take(DOF_COUNT)
        {
            let mut outputs = subdevice.outputs_raw_mut();
            let start = idx * RX_PDO_BYTES;
            let copy_len = outputs.len().min(RX_PDO_BYTES);
            outputs[..copy_len].copy_from_slice(&self.wire_rx_scratch[start..start + copy_len]);
        }

        // 3. Escreve saídas PDI na porta secundária (ordem reversa do anel DOF_COUNT-1..0).
        for (step, subdevice) in self
            .secondary
            .group
            .iter(self.secondary.maindevice)
            .enumerate()
            .take(DOF_COUNT)
        {
            let joint_idx = DOF_COUNT - 1 - step;
            let mut outputs = subdevice.outputs_raw_mut();
            let start = joint_idx * RX_PDO_BYTES;
            let copy_len = outputs.len().min(RX_PDO_BYTES);
            outputs[..copy_len].copy_from_slice(&self.wire_rx_scratch[start..start + copy_len]);
        }

        // 4. Dispara troca simultânea nas duas portas com leitura real de DC system time.
        let primary_group = &self.primary.group;
        let primary_md = self.primary.maindevice;
        let secondary_group = &self.secondary.group;
        let secondary_md = self.secondary.maindevice;

        let (primary_res, secondary_res) = self.runtime.block_on(async {
            tokio::join!(
                primary_group.tx_rx_sync_system_time(primary_md),
                secondary_group.tx_rx_sync_system_time(secondary_md)
            )
        });

        let mut served = [false; DOF_COUNT];
        let mut primary_served_count = 0usize;
        let mut primary_wkc = 0u16;
        let mut secondary_wkc = 0u16;
        let mut measured_dc_time: Option<u64> = None;

        // 5. Decodifica TxPDO reais dos escravos alcançáveis pela porta primária.
        if let Ok(resp) = primary_res {
            primary_wkc = resp.working_counter;
            measured_dc_time = resp.extra;
            for (idx, subdevice) in self
                .primary
                .group
                .iter(self.primary.maindevice)
                .enumerate()
                .take(DOF_COUNT)
            {
                let is_op = resp
                    .subdevice_states
                    .get(idx)
                    .is_some_and(|s| *s == SubDeviceState::Op);
                if !is_op {
                    continue;
                }
                let inputs = subdevice.inputs_raw();
                if inputs.len() >= TX_PDO_BYTES {
                    let tx_start = idx * TX_PDO_BYTES;
                    self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES]
                        .copy_from_slice(&inputs[..TX_PDO_BYTES]);
                    if let Ok(decoded) = TxPdo::unpack_from_slice(
                        &self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                    ) {
                        rx_feedback[idx] = decoded;
                        served[idx] = true;
                        primary_served_count += 1;
                    }
                }
            }
        }

        // 6. Reconcilia no mesmo ciclo os escravos faltantes pela porta secundária.
        if let Ok(resp) = secondary_res {
            secondary_wkc = resp.working_counter;
            if measured_dc_time.is_none() {
                measured_dc_time = resp.extra;
            }
            for (step, subdevice) in self
                .secondary
                .group
                .iter(self.secondary.maindevice)
                .enumerate()
                .take(DOF_COUNT)
            {
                let joint_idx = DOF_COUNT - 1 - step;
                if served[joint_idx] {
                    continue;
                }
                let is_op = resp
                    .subdevice_states
                    .get(step)
                    .is_some_and(|s| *s == SubDeviceState::Op);
                if !is_op {
                    continue;
                }
                let inputs = subdevice.inputs_raw();
                if inputs.len() >= TX_PDO_BYTES {
                    let tx_start = joint_idx * TX_PDO_BYTES;
                    self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES]
                        .copy_from_slice(&inputs[..TX_PDO_BYTES]);
                    if let Ok(decoded) = TxPdo::unpack_from_slice(
                        &self.wire_tx_scratch[tx_start..tx_start + TX_PDO_BYTES],
                    ) {
                        rx_feedback[joint_idx] = decoded;
                        served[joint_idx] = true;
                    }
                }
            }
        }

        let served_count = served.iter().filter(|&&ok| ok).count();
        let dc_offset_ns = self.compute_measured_dc_offset_ns(measured_dc_time);
        let report = reconcile_ring_cycle(
            cycle_seq,
            primary_wkc,
            secondary_wkc,
            served_count,
            primary_served_count,
            dc_offset_ns,
        );
        self.last_health = report.health;
        report
    }

    fn execute_sdo(&mut self, request: &SdoRequest) -> SdoResponse {
        let joint_idx = request.address.joint.index();
        let index = request.address.index;
        let subindex = request.address.subindex;

        let subdevice_opt = self
            .primary
            .group
            .subdevice(self.primary.maindevice, joint_idx)
            .ok()
            .or_else(|| {
                let rev_idx = DOF_COUNT.saturating_sub(1 + joint_idx);
                self.secondary
                    .group
                    .subdevice(self.secondary.maindevice, rev_idx)
                    .ok()
            });

        let Some(subdevice) = subdevice_opt else {
            return SdoResponse {
                request_id: request.request_id,
                address: request.address,
                result: Err(SdoError::SlaveUnreachable),
            };
        };

        let result = self.runtime.block_on(async {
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
        TransportMode::EtherCrabHardware
    }
}

/// Estado interno de um servo-drive CiA 402 virtual no simulador de anéis duplos em memória.
#[derive(Debug, Clone)]
struct VirtualCia402Drive {
    joint: JointId,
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

impl VirtualCia402Drive {
    fn new(joint: JointId, station_alias: u16) -> Self {
        Self {
            joint,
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
/// - `UpperBody`: 18 drives (aliases `1..=18`), 19 segmentos de cabo (`0..=18`)
/// - `LowerBody`: 15 drives (aliases `19..=33`), 16 segmentos de cabo (`0..=15`)
///
/// Cada escravo é resolvido exclusivamente por `station_alias` (nunca por `DOF_COUNT - 1 - step`).
pub struct InMemoryRedundantRing {
    drives: [VirtualCia402Drive; DOF_COUNT],
    /// Integridade física dos 19 segmentos do anel superior (`0..=18`).
    upper_cable_intact: [bool; UPPER_DOF_COUNT + 1],
    /// Integridade física dos 16 segmentos do anel inferior (`0..=15`).
    lower_cable_intact: [bool; LOWER_DOF_COUNT + 1],
    /// Buffers pré-alocados de serialização `ethercrab-wire` (zero alocação no laço RT).
    wire_rx_scratch: [u8; RX_PDO_BYTES * DOF_COUNT],
    wire_tx_scratch: [u8; TX_PDO_BYTES * DOF_COUNT],
    upper_health: RingHealth,
    lower_health: RingHealth,
    last_health: RingHealth,
    actuator_map: ActuatorMap,
}

impl Default for InMemoryRedundantRing {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryRedundantRing {
    /// Cria dois anéis redundantes simulados com todos os 33 drives e cabos íntegros.
    pub fn new() -> Self {
        let actuator_map = ActuatorMap::humanoid_33dof();
        let drives = core::array::from_fn(|i| {
            let spec = actuator_map.specs()[i];
            VirtualCia402Drive::new(spec.id, spec.station_alias)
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

    /// Quantos escravos do domínio são alcançáveis pela porta primária.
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

    /// Quantos escravos do domínio são alcançáveis pela porta secundária.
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

    /// Resolve o índice global de uma junta a partir do `station_alias` do escravo.
    fn joint_index_by_station_alias(&self, alias: u16) -> Option<usize> {
        self.actuator_map
            .specs()
            .iter()
            .find(|spec| spec.station_alias == alias)
            .map(|spec| spec.id.index())
    }
}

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

        // 1. Empacota RxPDO do domínio no buffer pré-alocado (zero alocação).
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

        // 2. Porta primária: percorre escravos alcançáveis resolvendo cada junta por station_alias.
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

        // 3. Porta secundária: percorre escravos alcançáveis no sentido reverso,
        //    endereçando exclusivamente via station_alias (nunca DOF_COUNT - 1 - step).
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

        let served_count = served[..dof_count].iter().filter(|&&ok| ok).count();
        let reconciled_wkc = (served_count as u16).saturating_mul(WKC_PER_SLAVE);
        let health = if ring_closed && reconciled_wkc == expected_wkc {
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
            for (local_idx, &is_served) in served[..dof_count].iter().enumerate() {
                if !is_served {
                    self.drives[offset + local_idx].operational_al_state = false;
                }
            }
            RingHealth::DoubleBreakFault {
                reconciled_wkc,
                expected_wkc,
            }
        };

        match domain {
            RingDomain::UpperBody => self.upper_health = health,
            RingDomain::LowerBody => self.lower_health = health,
        }

        let bidirectional_active = !ring_closed && health.all_slaves_reachable();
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
            expected_wkc,
            health,
            bidirectional_active,
            dc_offset_ns,
        }
    }

    fn domain_health(&self, domain: RingDomain) -> RingHealth {
        match domain {
            RingDomain::UpperBody => self.upper_health,
            RingDomain::LowerBody => self.lower_health,
        }
    }
}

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
        let local_idx = joint.index() - domain.global_offset();
        let primary_count = self.primary_reachable_count(domain);
        let secondary_count = self.secondary_reachable_count(domain);
        let reachable = local_idx < primary_count
            || local_idx >= domain.dof_count().saturating_sub(secondary_count);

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
        let dup = EtherCrabHardwareConfig::default_1khz("eth0", "eth0");
        assert!(matches!(
            EtherCrabRedundantRing::connect(dup),
            Err(EtherCrabTransportError::InvalidInterface(_))
        ));

        let empty = EtherCrabHardwareConfig::default_1khz("", "eth1");
        assert!(matches!(
            EtherCrabRedundantRing::connect(empty),
            Err(EtherCrabTransportError::InvalidInterface(_))
        ));

        let nonexistent =
            EtherCrabHardwareConfig::default_1khz("arkhe_nonexistent_p0", "arkhe_nonexistent_s1");
        assert!(matches!(
            EtherCrabRedundantRing::connect(nonexistent),
            Err(EtherCrabTransportError::InterfaceBind { .. })
        ));
    }
}
