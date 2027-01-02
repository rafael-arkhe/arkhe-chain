//! Contratos leves de topologia de anel redundante EtherCAT (33 DOF: 18 superiores e
//! 15 inferiores), reconciliação de Working Counter (WKC) sem alocação e traits de
//! transporte desacoplados de `ethercrab` e `tokio`.

use crate::actuators::{
    ActuatorGroup, ActuatorMap, JointId, DOF_COUNT, LOWER_DOF_COUNT, UPPER_DOF_COUNT,
};
use crate::cia402::{RxPdo, TxPdo};
use crate::sdo::{SdoRequest, SdoResponse};
use serde::{Deserialize, Serialize};

/// Contribuição esperada de Working Counter por escravo em um ciclo LRW (leitura + escrita).
pub const WKC_PER_SLAVE: u16 = 3;
/// Working Counter esperado para o grupo superior (18 DOF).
pub const EXPECTED_UPPER_WKC: u16 = (UPPER_DOF_COUNT as u16) * WKC_PER_SLAVE;
/// Working Counter esperado para o grupo inferior (15 DOF).
pub const EXPECTED_LOWER_WKC: u16 = (LOWER_DOF_COUNT as u16) * WKC_PER_SLAVE;
/// Working Counter esperado para o anel superior (alias canônico de `EXPECTED_UPPER_WKC`).
pub const UPPER_RING_WKC: u16 = EXPECTED_UPPER_WKC;
/// Working Counter esperado para o anel inferior (alias canônico de `EXPECTED_LOWER_WKC`).
pub const LOWER_RING_WKC: u16 = EXPECTED_LOWER_WKC;
/// Working Counter total esperado para todos os 33 drives operacionais.
pub const EXPECTED_RING_WKC: u16 = (DOF_COUNT as u16) * WKC_PER_SLAVE;
/// Número máximo de juntas em um único domínio de anel (`max(18, 15) = 18`).
pub const MAX_DOMAIN_DOFS: usize = UPPER_DOF_COUNT;
/// Prazo determinístico padrão de troca PDU por anel em microssegundos (`400 µs`).
pub const DEFAULT_PDU_TIMEOUT_US: u64 = 400;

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

/// Modo de transporte ativo no mestre EtherCAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportMode {
    /// Hardware real via `ethercrab` sobre quatro interfaces Ethernet Linux em dois anéis redundantes.
    EtherCrabHardware,
    /// Simulação determinística em memória (requer opt-in explícito `--simulate` + `sim-test-only`).
    InMemorySimulation,
}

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
    /// Anel fechado íntegro: todos os escravos respondem pela porta primária.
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
    /// Retorna `true` se todos os escravos continuam acessíveis sem queda operacional.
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
        let upper_group = GroupRingCycleReport {
            group: ActuatorGroup::UpperBody,
            primary_wkc: self.upper.primary_wkc,
            secondary_wkc: self.upper.secondary_wkc,
            reconciled_wkc: self.upper.reconciled_wkc,
            expected_wkc: self.upper.expected_wkc,
            health: self.upper.health,
            bidirectional_active: self.upper.bidirectional_active,
            dc_offset_ns: self.upper.dc_offset_ns,
            timed_out_ports: self.upper.upper.timed_out_ports,
        };
        let lower_group = GroupRingCycleReport {
            group: ActuatorGroup::LowerBody,
            primary_wkc: self.lower.primary_wkc,
            secondary_wkc: self.lower.secondary_wkc,
            reconciled_wkc: self.lower.reconciled_wkc,
            expected_wkc: self.lower.expected_wkc,
            health: self.lower.health,
            bidirectional_active: self.lower.bidirectional_active,
            dc_offset_ns: self.lower.dc_offset_ns,
            timed_out_ports: self.lower.lower.timed_out_ports,
        };
        reconcile_dual_group_ring_cycle(self.cycle_seq, upper_group, lower_group)
    }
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
        let upper = RingCycleReport {
            cycle_seq,
            primary_wkc: aggregate.upper.primary_wkc,
            secondary_wkc: aggregate.upper.secondary_wkc,
            reconciled_wkc: aggregate.upper.reconciled_wkc,
            expected_wkc: aggregate.upper.expected_wkc,
            health: aggregate.upper.health,
            bidirectional_active: aggregate.upper.bidirectional_active,
            dc_offset_ns: aggregate.upper.dc_offset_ns,
            upper: aggregate.upper,
            lower: GroupRingCycleReport::initial(ActuatorGroup::LowerBody),
        };
        let lower = RingCycleReport {
            cycle_seq,
            primary_wkc: aggregate.lower.primary_wkc,
            secondary_wkc: aggregate.lower.secondary_wkc,
            reconciled_wkc: aggregate.lower.reconciled_wkc,
            expected_wkc: aggregate.lower.expected_wkc,
            health: aggregate.lower.health,
            bidirectional_active: aggregate.lower.bidirectional_active,
            dc_offset_ns: aggregate.lower.dc_offset_ns,
            upper: GroupRingCycleReport::initial(ActuatorGroup::UpperBody),
            lower: aggregate.lower,
        };
        DualRingCycleReport {
            cycle_seq,
            upper,
            lower,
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

/// Reconcilia WKC, saúde do anel e desvio de Distributed Clocks para um domínio isolado
/// (`UpperBody` 18 DOF ou `LowerBody` 15 DOF), sem alocação.
#[allow(clippy::too_many_arguments)]
pub fn reconcile_domain_ring_cycle(
    domain: RingDomain,
    cycle_seq: u64,
    primary_wkc: u16,
    secondary_wkc: u16,
    served_count: usize,
    primary_served_count: usize,
    dc_offset_ns: i64,
    timed_out_ports: u8,
) -> RingCycleReport {
    let group_report = reconcile_group_ring_cycle(
        domain.actuator_group(),
        primary_wkc,
        secondary_wkc,
        served_count,
        primary_served_count,
        dc_offset_ns,
        timed_out_ports,
    );
    let (upper, lower) = match domain {
        RingDomain::UpperBody => (
            group_report,
            GroupRingCycleReport::initial(ActuatorGroup::LowerBody),
        ),
        RingDomain::LowerBody => (
            GroupRingCycleReport::initial(ActuatorGroup::UpperBody),
            group_report,
        ),
    };
    RingCycleReport {
        cycle_seq,
        primary_wkc: group_report.primary_wkc,
        secondary_wkc: group_report.secondary_wkc,
        reconciled_wkc: group_report.reconciled_wkc,
        expected_wkc: group_report.expected_wkc,
        health: group_report.health,
        bidirectional_active: group_report.bidirectional_active,
        dc_offset_ns: group_report.dc_offset_ns,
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
