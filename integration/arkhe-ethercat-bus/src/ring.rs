//! Topologia de anel redundante EtherCAT com envio simultâneo nas portas
//! primária e secundária, reconciliação do Working Counter (WKC) por ciclo
//! e modo de simulação em memória para testes de injeção de falha em CI.

use crate::actuators::{ActuatorMap, JointId, DOF_COUNT};
use crate::cia402::{Cia402State, RxPdo, TxPdo, RX_PDO_BYTES, TX_PDO_BYTES};
use crate::sdo::{
    coe_index, SdoAddress, SdoError, SdoOperation, SdoRequest, SdoResponse, SdoValue,
};
use ethercrab::{MainDeviceConfig, RetryBehaviour, Timeouts};
use ethercrab_wire::{EtherCrabWireRead, EtherCrabWireWrite};
use serde::{Deserialize, Serialize};
use std::time::Duration;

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
        for slave in 0..DOF_COUNT {
            if !self.cable_intact[slave] {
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
}
