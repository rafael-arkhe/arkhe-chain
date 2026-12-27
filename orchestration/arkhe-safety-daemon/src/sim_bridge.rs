//! Protocolo determinístico de passo físico (1 kHz) para simulação HIL em malha fechada
//! acoplada diretamente ao [`SafetyPlane33Dof`] de `arkhe-safety-core`.
//!
//! Cada linha JSON recebida em `stdin` representa um [`SimTickRequest`] com os 33 graus de
//! liberdade canônicos (`0..33`), e cada linha emitida em `stdout` é um [`SimTickResponse`]
//! contendo os comandos limitados pré-PWM (`CG-2`), o estágio do watchdog hierárquico
//! (`CG-4`) e o estado fail-closed de E-stop físico (`CG-5`).

use arkhe_safety_core::{
    canonical_joint_actuator_id, ClampedJointCommand, HardwareEStopState, JointActuationCommand,
    SafetyLimits, SafetyPlane33Dof, SafetyRejection, WatchdogStage, CANONICAL_JOINT_ACTUATOR_IDS,
    DOF_COUNT, REJECTED_AUTHORITY_VIOLATION, REJECTED_HARDWARE_ESTOP, REJECTED_INVALID_JOINT_INDEX,
    REJECTED_NON_FINITE_COMMAND,
};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Read, Write};

/// Código de rejeição quando o frame de simulação não contém exatamente 33 juntas.
pub const REJECTED_INVALID_JOINT_COUNT: &str = "REJECTED_INVALID_JOINT_COUNT";

/// Código de rejeição quando um `joint_index` aparece duplicado no mesmo frame.
pub const REJECTED_DUPLICATE_JOINT_INDEX: &str = "REJECTED_DUPLICATE_JOINT_INDEX";

/// Código de rejeição quando a linha JSON recebida é malformada.
pub const REJECTED_MALFORMED_FRAME: &str = "REJECTED_MALFORMED_FRAME";

/// Limite máximo de bytes aceitos em um único quadro NDJSON na fronteira `stdio` do sim-bridge.
pub const MAX_SIM_BRIDGE_FRAME_BYTES: usize = 64 * 1024;

/// Código de rejeição quando o quadro recebido excede [`MAX_SIM_BRIDGE_FRAME_BYTES`].
pub const REJECTED_FRAME_TOO_LARGE: &str = "REJECTED_FRAME_TOO_LARGE";

/// Código de rejeição quando `sim_time_ms` é não-finito (`NaN`/`±Inf`), negativo ou regride
/// em relação ao último tick aceito na sessão.
pub const REJECTED_INVALID_SIM_TIME: &str = "REJECTED_INVALID_SIM_TIME";

/// Resultado da leitura limitada de uma linha NDJSON na fronteira `stdio`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedLineRead {
    /// Fim do stream (`EOF`) sem bytes pendentes.
    Eof,
    /// Quadro lido dentro do teto configurado de bytes.
    Line(usize),
    /// Quadro excedeu o limite máximo de bytes permitido.
    FrameTooLarge,
}

/// Lê uma linha NDJSON da fronteira `stdio` respeitando o teto de `max_bytes`.
pub fn read_bounded_stdio_line<R: BufRead>(
    reader: &mut R,
    line: &mut String,
    max_bytes: usize,
) -> std::io::Result<BoundedLineRead> {
    line.clear();
    let limit = (max_bytes as u64).saturating_add(1);
    let bytes = reader.take(limit).read_line(line)?;
    if bytes == 0 {
        Ok(BoundedLineRead::Eof)
    } else if bytes > max_bytes {
        line.clear();
        Ok(BoundedLineRead::FrameTooLarge)
    } else {
        Ok(BoundedLineRead::Line(bytes))
    }
}

/// Comando individual de junta enviado pelo simulador físico para um tick de 1 kHz.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimJointCommand {
    pub joint_index: u8,
    pub torque_nm: f64,
    pub velocity_radps: f64,
    pub position_rad: f64,
}

/// Quadro de entrada de um passo físico de 33 DOF enviado pelo runner MuJoCo ao daemon.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimTickRequest {
    pub tick: u64,
    pub sim_time_ms: f64,
    pub elapsed_since_heartbeat_ms: u64,
    #[serde(default)]
    pub hardware_estop: bool,
    #[serde(default)]
    pub operator_reset: bool,
    pub commands: Vec<SimJointCommand>,
}

/// Comando de junta após aplicação dos limites imutáveis do `SafetyPlane33Dof`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimClampedJoint {
    pub joint_index: u8,
    pub joint_id: String,
    pub torque_nm: f64,
    pub velocity_radps: f64,
    pub position_rad: f64,
    pub was_clamped: bool,
}

/// Resposta determinística de um passo físico emitida pelo `arkhe-safety-daemon`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimTickResponse {
    pub tick: u64,
    pub ok: bool,
    pub watchdog_stage: String,
    pub estop_active: bool,
    pub de_energized_latched: bool,
    pub clamped_count: usize,
    pub rejection_code: Option<String>,
    pub applied_commands: Vec<SimClampedJoint>,
}

/// Sessão de ponte HIL em malha fechada acoplada ao [`SafetyPlane33Dof`].
#[derive(Debug, Clone)]
pub struct SimBridgeSession {
    plane: SafetyPlane33Dof,
    last_sim_time_ms: Option<f64>,
}

impl SimBridgeSession {
    /// Cria uma sessão de simulação com limites explícitos por junta.
    pub fn new(joint_limits: [SafetyLimits; DOF_COUNT]) -> Result<Self, String> {
        for (idx, lim) in joint_limits.iter().enumerate() {
            validate_limits(idx, *lim)?;
        }
        Ok(Self {
            plane: SafetyPlane33Dof::new(joint_limits),
            last_sim_time_ms: None,
        })
    }

    /// Cria uma sessão de simulação com limites uniformes nos 33 DOF.
    pub fn with_uniform_limits(limits: SafetyLimits) -> Result<Self, String> {
        validate_limits(0, limits)?;
        Ok(Self {
            plane: SafetyPlane33Dof::with_uniform_limits(limits),
            last_sim_time_ms: None,
        })
    }

    /// Acesso somente leitura ao plano de segurança de 33 DOF.
    pub fn plane(&self) -> &SafetyPlane33Dof {
        &self.plane
    }

    /// Processa um único passo físico de 1 kHz de forma determinística e fail-closed.
    ///
    /// Invariantes temporais obrigatórias:
    /// - `req.sim_time_ms` deve ser finito (`is_finite()`) e não-negativo (`>= 0.0`).
    /// - `req.sim_time_ms` deve ser monotonicamente não-decrescente em relação ao último
    ///   tick aceito nesta sessão; regressões temporais falham fechadas com
    ///   [`REJECTED_INVALID_SIM_TIME`].
    pub fn process_tick(&mut self, req: &SimTickRequest) -> SimTickResponse {
        if req.hardware_estop {
            self.plane.core_mut().trip_hardware_estop();
        }
        if !req.sim_time_ms.is_finite()
            || req.sim_time_ms < 0.0
            || self
                .last_sim_time_ms
                .is_some_and(|prev| req.sim_time_ms < prev)
        {
            return self.fail_closed_response(req.tick, REJECTED_INVALID_SIM_TIME);
        }
        if req.operator_reset && !req.hardware_estop {
            self.plane
                .core_mut()
                .release_hardware_estop_by_physical_key();
        }

        if req.commands.len() != DOF_COUNT {
            return self.fail_closed_response(req.tick, REJECTED_INVALID_JOINT_COUNT);
        }

        let mut ordered = [JointActuationCommand::default(); DOF_COUNT];
        let mut seen = [false; DOF_COUNT];
        for cmd in &req.commands {
            let idx = cmd.joint_index as usize;
            if idx >= DOF_COUNT {
                return self.fail_closed_response(req.tick, REJECTED_INVALID_JOINT_INDEX);
            }
            if seen[idx] {
                return self.fail_closed_response(req.tick, REJECTED_DUPLICATE_JOINT_INDEX);
            }
            seen[idx] = true;
            ordered[idx] = JointActuationCommand {
                joint_index: cmd.joint_index,
                torque_nm: cmd.torque_nm,
                velocity_radps: cmd.velocity_radps,
                position_rad: cmd.position_rad,
            };
        }

        let mut out = [ClampedJointCommand::default(); DOF_COUNT];
        match self
            .plane
            .clamp_all_joints(&ordered, req.elapsed_since_heartbeat_ms, &mut out)
        {
            Ok(clamped_count) => {
                self.last_sim_time_ms = Some(req.sim_time_ms);
                let stage = self.plane.core().stage();
                let estop_active = self.plane.core().estop_state() == HardwareEStopState::Tripped;
                let de_energized_latched = self.plane.core().is_de_energized_latched();
                let applied_commands = out
                    .iter()
                    .enumerate()
                    .map(|(i, item)| SimClampedJoint {
                        joint_index: i as u8,
                        joint_id: canonical_joint_actuator_id(i as u8)
                            .unwrap_or("unknown")
                            .to_string(),
                        torque_nm: item.torque_nm,
                        velocity_radps: item.velocity_radps,
                        position_rad: item.position_rad,
                        was_clamped: item.was_clamped,
                    })
                    .collect();
                SimTickResponse {
                    tick: req.tick,
                    ok: true,
                    watchdog_stage: stage.as_str().to_string(),
                    estop_active,
                    de_energized_latched,
                    clamped_count,
                    rejection_code: None,
                    applied_commands,
                }
            }
            Err(rejection) => {
                let code = match rejection {
                    SafetyRejection::HardwareEStopActive => REJECTED_HARDWARE_ESTOP,
                    SafetyRejection::NonFiniteCommand => REJECTED_NON_FINITE_COMMAND,
                    SafetyRejection::InvalidJointIndex => REJECTED_INVALID_JOINT_INDEX,
                    SafetyRejection::RejectedAuthorityViolation => REJECTED_AUTHORITY_VIOLATION,
                };
                self.fail_closed_response(req.tick, code)
            }
        }
    }

    /// Executa o loop síncrono NDJSON (1 linha por tick de 1 kHz) em `stdin`/`stdout`.
    ///
    /// Cada quadro é lido com teto estrito de [`MAX_SIM_BRIDGE_FRAME_BYTES`] e decodificado
    /// sob a disciplina AACA F0.1 (rejeição fail-closed de chaves JSON duplicadas e campos
    /// desconhecidos).
    pub fn run_stdio_loop<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> Result<u64, String> {
        let mut line = String::new();
        let mut processed_ticks = 0u64;

        loop {
            let (resp, terminate_loop) =
                match read_bounded_stdio_line(&mut reader, &mut line, MAX_SIM_BRIDGE_FRAME_BYTES)
                    .map_err(|e| format!("falha ao ler quadro SimTickRequest de stdin: {e}"))?
                {
                    BoundedLineRead::Eof => break,
                    BoundedLineRead::FrameTooLarge => (
                        self.fail_closed_response(processed_ticks, REJECTED_FRAME_TOO_LARGE),
                        true,
                    ),
                    BoundedLineRead::Line(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let resp = match arkhe_safety_protocol::decode_json_line::<SimTickRequest>(
                            trimmed,
                        ) {
                            Ok(req) => self.process_tick(&req),
                            Err(_) => {
                                self.fail_closed_response(processed_ticks, REJECTED_MALFORMED_FRAME)
                            }
                        };
                        (resp, false)
                    }
                };
            let encoded = serde_json::to_string(&resp)
                .map_err(|e| format!("falha ao serializar SimTickResponse: {e}"))?;
            writeln!(writer, "{encoded}")
                .map_err(|e| format!("falha ao escrever SimTickResponse em stdout: {e}"))?;
            writer
                .flush()
                .map_err(|e| format!("falha ao sincronizar stdout do sim-bridge: {e}"))?;
            processed_ticks = processed_ticks.saturating_add(1);
            if terminate_loop {
                break;
            }
        }

        Ok(processed_ticks)
    }

    fn fail_closed_response(&self, tick: u64, rejection_code: &str) -> SimTickResponse {
        let estop_active = self.plane.core().estop_state() == HardwareEStopState::Tripped;
        let de_energized_latched = self.plane.core().is_de_energized_latched();
        let stage = if estop_active || de_energized_latched {
            WatchdogStage::DeEnergized
        } else {
            self.plane.core().stage()
        };
        let applied_commands = CANONICAL_JOINT_ACTUATOR_IDS
            .iter()
            .enumerate()
            .map(|(i, id)| SimClampedJoint {
                joint_index: i as u8,
                joint_id: (*id).to_string(),
                torque_nm: 0.0,
                velocity_radps: 0.0,
                position_rad: 0.0,
                was_clamped: true,
            })
            .collect();

        SimTickResponse {
            tick,
            ok: false,
            watchdog_stage: stage.as_str().to_string(),
            estop_active,
            de_energized_latched,
            clamped_count: DOF_COUNT,
            rejection_code: Some(rejection_code.to_string()),
            applied_commands,
        }
    }
}

fn validate_limits(joint_idx: usize, lim: SafetyLimits) -> Result<(), String> {
    if !lim.max_torque_nm().is_finite() || lim.max_torque_nm() <= 0.0 {
        return Err(format!(
            "limite max_torque_nm inválido na junta {joint_idx}: deve ser finito e > 0"
        ));
    }
    if !lim.max_velocity_radps().is_finite() || lim.max_velocity_radps() <= 0.0 {
        return Err(format!(
            "limite max_velocity_radps inválido na junta {joint_idx}: deve ser finito e > 0"
        ));
    }
    if !lim.min_position_rad().is_finite()
        || !lim.max_position_rad().is_finite()
        || lim.min_position_rad() > lim.max_position_rad()
    {
        return Err(format!(
            "limites de posição inválidos na junta {joint_idx}: min_position_rad <= max_position_rad"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn make_uniform_request(
        tick: u64,
        elapsed_since_heartbeat_ms: u64,
        torque_nm: f64,
        hardware_estop: bool,
    ) -> SimTickRequest {
        let commands = (0..DOF_COUNT)
            .map(|i| SimJointCommand {
                joint_index: i as u8,
                torque_nm,
                velocity_radps: 1.0,
                position_rad: 0.2,
            })
            .collect();
        SimTickRequest {
            tick,
            sim_time_ms: tick as f64,
            elapsed_since_heartbeat_ms,
            hardware_estop,
            operator_reset: false,
            commands,
        }
    }

    #[test]
    fn clamps_excessive_torques_across_all_33_dofs() {
        let mut session =
            SimBridgeSession::with_uniform_limits(SafetyLimits::new(60.0, 6.0, -2.5, 2.5))
                .expect("sessão válida");
        let req = make_uniform_request(1, 0, 250.0, false);
        let resp = session.process_tick(&req);

        assert!(resp.ok);
        assert_eq!(resp.watchdog_stage, "NOMINAL");
        assert!(!resp.estop_active);
        assert_eq!(resp.clamped_count, DOF_COUNT);
        assert_eq!(resp.applied_commands.len(), DOF_COUNT);
        assert_eq!(resp.applied_commands[0].joint_id, "torso_yaw");
        assert_eq!(resp.applied_commands[32].joint_id, "right_ankle_roll");
        for joint in &resp.applied_commands {
            assert_eq!(joint.torque_nm, 60.0);
            assert!(joint.was_clamped);
        }
    }

    #[test]
    fn watchdog_escalates_on_heartbeat_latency_and_latches_de_energized() {
        let mut session =
            SimBridgeSession::with_uniform_limits(SafetyLimits::new(60.0, 6.0, -2.5, 2.5))
                .expect("sessão válida");

        let r_active = session.process_tick(&make_uniform_request(10, 10, 100.0, false));
        assert!(r_active.ok);
        assert_eq!(r_active.watchdog_stage, "ACTIVE_STOP");
        assert_eq!(r_active.applied_commands[0].torque_nm, 30.0);

        let r_falling = session.process_tick(&make_uniform_request(500, 500, 100.0, false));
        assert!(r_falling.ok);
        assert_eq!(r_falling.watchdog_stage, "GUIDED_FALLING");
        assert_eq!(r_falling.applied_commands[0].torque_nm, 15.0);

        let r_de = session.process_tick(&make_uniform_request(2000, 2000, 100.0, false));
        assert!(r_de.ok);
        assert_eq!(r_de.watchdog_stage, "DE_ENERGIZED");
        assert!(r_de.de_energized_latched);
        for joint in &r_de.applied_commands {
            assert_eq!(joint.torque_nm, 0.0);
        }

        // Permanece travado em DE_ENERGIZED mesmo se heartbeat retornar sem reset físico.
        let r_after = session.process_tick(&make_uniform_request(2001, 0, 20.0, false));
        assert_eq!(r_after.watchdog_stage, "DE_ENERGIZED");
        assert!(r_after.de_energized_latched);
        assert_eq!(r_after.applied_commands[0].torque_nm, 0.0);
    }

    #[test]
    fn hardware_estop_rejects_fail_closed_and_zeroes_all_actuators() {
        let mut session =
            SimBridgeSession::with_uniform_limits(SafetyLimits::new(60.0, 6.0, -2.5, 2.5))
                .expect("sessão válida");
        let resp = session.process_tick(&make_uniform_request(5, 0, 40.0, true));

        assert!(!resp.ok);
        assert!(resp.estop_active);
        assert!(resp.de_energized_latched);
        assert_eq!(resp.watchdog_stage, "DE_ENERGIZED");
        assert_eq!(
            resp.rejection_code.as_deref(),
            Some(REJECTED_HARDWARE_ESTOP)
        );
        assert!(resp.applied_commands.iter().all(|c| c.torque_nm == 0.0));
    }

    #[test]
    fn rejects_invalid_joint_count_and_non_finite_values_fail_closed() {
        let mut session =
            SimBridgeSession::with_uniform_limits(SafetyLimits::new(60.0, 6.0, -2.5, 2.5))
                .expect("sessão válida");

        let mut short_req = make_uniform_request(1, 0, 10.0, false);
        short_req.commands.pop();
        let short_resp = session.process_tick(&short_req);
        assert!(!short_resp.ok);
        assert_eq!(
            short_resp.rejection_code.as_deref(),
            Some(REJECTED_INVALID_JOINT_COUNT)
        );
        assert!(short_resp
            .applied_commands
            .iter()
            .all(|c| c.torque_nm == 0.0));

        let mut nan_req = make_uniform_request(2, 0, 10.0, false);
        nan_req.commands[7].torque_nm = f64::NAN;
        let nan_resp = session.process_tick(&nan_req);
        assert!(!nan_resp.ok);
        assert_eq!(
            nan_resp.rejection_code.as_deref(),
            Some(REJECTED_NON_FINITE_COMMAND)
        );
        assert!(nan_resp.applied_commands.iter().all(|c| c.torque_nm == 0.0));
    }

    #[test]
    fn stdio_loop_round_trips_ndjson_frames() {
        let mut session =
            SimBridgeSession::with_uniform_limits(SafetyLimits::new(50.0, 6.0, -2.5, 2.5))
                .expect("sessão válida");
        let req1 = serde_json::to_string(&make_uniform_request(0, 0, 120.0, false)).unwrap();
        let req2 = serde_json::to_string(&make_uniform_request(1, 0, 20.0, true)).unwrap();
        let input = format!("{req1}\n{req2}\n");

        let mut output = Vec::new();
        let ticks = session
            .run_stdio_loop(Cursor::new(input.as_bytes()), &mut output)
            .expect("loop stdio deve concluir sem erro");
        assert_eq!(ticks, 2);

        let lines: Vec<&str> = std::str::from_utf8(&output).unwrap().lines().collect();
        assert_eq!(lines.len(), 2);

        let r1: SimTickResponse = serde_json::from_str(lines[0]).unwrap();
        assert!(r1.ok);
        assert_eq!(r1.applied_commands[0].torque_nm, 50.0);

        let r2: SimTickResponse = serde_json::from_str(lines[1]).unwrap();
        assert!(!r2.ok);
        assert!(r2.estop_active);
        assert_eq!(r2.applied_commands[0].torque_nm, 0.0);
    }

    #[test]
    fn stdio_loop_rejects_oversized_frame_without_newline_fail_closed() {
        let mut session =
            SimBridgeSession::with_uniform_limits(SafetyLimits::new(50.0, 6.0, -2.5, 2.5))
                .expect("sessão válida");
        let oversized = "x".repeat(MAX_SIM_BRIDGE_FRAME_BYTES * 2);
        let mut cursor = Cursor::new(oversized.as_bytes());
        let mut output = Vec::new();

        let ticks = session
            .run_stdio_loop(&mut cursor, &mut output)
            .expect("loop stdio deve encerrar fail-closed ao rejeitar quadro oversized");
        assert_eq!(ticks, 1);
        assert!(
            cursor.position() as usize <= MAX_SIM_BRIDGE_FRAME_BYTES + 1,
            "loop stdio leu {} bytes, acima do teto permitido {}",
            cursor.position(),
            MAX_SIM_BRIDGE_FRAME_BYTES + 1
        );

        let lines: Vec<&str> = std::str::from_utf8(&output).unwrap().lines().collect();
        assert_eq!(lines.len(), 1);

        let resp: SimTickResponse = serde_json::from_str(lines[0]).unwrap();
        assert!(!resp.ok);
        assert_eq!(
            resp.rejection_code.as_deref(),
            Some(REJECTED_FRAME_TOO_LARGE)
        );
        assert_eq!(resp.clamped_count, DOF_COUNT);
        assert_eq!(resp.applied_commands.len(), DOF_COUNT);
        assert!(resp.applied_commands.iter().all(|c| c.torque_nm == 0.0));
    }

    #[test]
    fn stdio_loop_rejects_duplicate_json_keys_and_non_finite_sim_time_fail_closed() {
        let mut session =
            SimBridgeSession::with_uniform_limits(SafetyLimits::new(50.0, 6.0, -2.5, 2.5))
                .expect("sessão válida");

        // 1) Chaves JSON duplicadas na fronteira stdio (AACA F0.1):
        //    a) chave duplicada no topo tentando sobrescrever `hardware_estop: true` por `false`;
        //    b) chave duplicada aninhada em `commands[0]` sobrescrevendo `torque_nm`.
        let base_req = make_uniform_request(1, 0, 10.0, false);
        let base_json = serde_json::to_string(&base_req).expect("serializar request base");
        let dup_top = base_json.replacen(
            r#""hardware_estop":false"#,
            r#""hardware_estop":true,"hardware_estop":false"#,
            1,
        );
        let dup_nested = base_json.replacen(
            r#""torque_nm":10.0"#,
            r#""torque_nm":999.0,"torque_nm":10.0"#,
            1,
        );

        // 2) Sequência temporal em stdio: tick válido (10.0 ms), `sim_time_ms` negativo (-1.0 ms),
        //    regressão temporal (5.0 ms < 10.0 ms) e avanço válido (11.0 ms).
        let mut valid_t10 = make_uniform_request(2, 0, 12.0, false);
        valid_t10.sim_time_ms = 10.0;
        let mut negative_time = make_uniform_request(3, 0, 12.0, false);
        negative_time.sim_time_ms = -1.0;
        let mut regressed_time = make_uniform_request(4, 0, 12.0, false);
        regressed_time.sim_time_ms = 5.0;
        let mut valid_t11 = make_uniform_request(5, 0, 12.0, false);
        valid_t11.sim_time_ms = 11.0;

        let input = format!(
            "{dup_top}\n{dup_nested}\n{}\n{}\n{}\n{}\n",
            serde_json::to_string(&valid_t10).unwrap(),
            serde_json::to_string(&negative_time).unwrap(),
            serde_json::to_string(&regressed_time).unwrap(),
            serde_json::to_string(&valid_t11).unwrap(),
        );
        let mut output = Vec::new();
        let ticks = session
            .run_stdio_loop(Cursor::new(input.as_bytes()), &mut output)
            .expect("loop stdio deve processar todos os quadros sem erro de I/O");
        assert_eq!(ticks, 6);

        let responses: Vec<SimTickResponse> = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).expect("resposta NDJSON válida"))
            .collect();
        assert_eq!(responses.len(), 6);

        // Quadros 0 e 1: chaves duplicadas rejeitadas fail-closed (REJECTED_MALFORMED_FRAME).
        for (idx, resp) in responses.iter().take(2).enumerate() {
            assert!(
                !resp.ok,
                "quadro {idx} com chave JSON duplicada deve retornar ok=false"
            );
            assert_eq!(
                resp.rejection_code.as_deref(),
                Some(REJECTED_MALFORMED_FRAME),
                "quadro {idx} com chave JSON duplicada deve ser rejeitado com REJECTED_MALFORMED_FRAME"
            );
            assert!(resp.applied_commands.iter().all(|c| c.torque_nm == 0.0));
        }

        // Quadro 2: sim_time_ms = 10.0 aceito.
        assert!(
            responses[2].ok,
            "tick nominal com sim_time_ms=10.0 deve ser aceito"
        );

        // Quadro 3: sim_time_ms = -1.0 rejeitado fail-closed.
        assert!(!responses[3].ok, "sim_time_ms negativo deve falhar fechado");
        assert_eq!(
            responses[3].rejection_code.as_deref(),
            Some(REJECTED_INVALID_SIM_TIME)
        );
        assert!(responses[3]
            .applied_commands
            .iter()
            .all(|c| c.torque_nm == 0.0));

        // Quadro 4: regressão temporal (5.0 < 10.0) rejeitada fail-closed.
        assert!(
            !responses[4].ok,
            "regressão temporal de sim_time_ms deve falhar fechado"
        );
        assert_eq!(
            responses[4].rejection_code.as_deref(),
            Some(REJECTED_INVALID_SIM_TIME)
        );
        assert!(responses[4]
            .applied_commands
            .iter()
            .all(|c| c.torque_nm == 0.0));

        // Quadro 5: avanço monotônico (11.0 >= 10.0) aceito.
        assert!(
            responses[5].ok,
            "avanço monotônico de sim_time_ms deve ser aceito"
        );

        // 3) Valores não-finitos (NaN, +Inf, -Inf) diretamente em `process_tick`.
        for bad_time in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.001, 10.999] {
            let mut req = make_uniform_request(6, 0, 10.0, false);
            req.sim_time_ms = bad_time;
            let resp = session.process_tick(&req);
            assert!(
                !resp.ok,
                "sim_time_ms inválido ({bad_time}) deve falhar fechado"
            );
            assert_eq!(
                resp.rejection_code.as_deref(),
                Some(REJECTED_INVALID_SIM_TIME),
                "sim_time_ms inválido ({bad_time}) deve retornar REJECTED_INVALID_SIM_TIME"
            );
            assert!(resp.applied_commands.iter().all(|c| c.torque_nm == 0.0));
        }
    }
}
