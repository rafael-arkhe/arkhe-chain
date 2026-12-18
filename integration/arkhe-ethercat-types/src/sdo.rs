//! Canal assíncrono SDO (Service Data Object / CoE) para parametrização e
//! diagnóstico fora do caminho crítico de tempo real de 1 kHz.

use crate::actuators::JointId;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;
use thiserror::Error;

/// Índices canônicos do dicionário de objetos CoE CiA 402.
pub mod coe_index {
    /// Registrador de erro padrão CiA 301 (`u8`).
    pub const ERROR_REGISTER: (u16, u8) = (0x1001, 0x00);
    /// Nome do dispositivo do fabricante (`String` / bytes).
    pub const MANUFACTURER_DEVICE_NAME: (u16, u8) = (0x1008, 0x00);
    /// Controlword CiA 402 (`u16`).
    pub const CONTROLWORD: (u16, u8) = (0x6040, 0x00);
    /// Statusword CiA 402 (`u16`).
    pub const STATUSWORD: (u16, u8) = (0x6041, 0x00);
    /// Modo de operação CiA 402 (`i8`).
    pub const MODES_OF_OPERATION: (u16, u8) = (0x6060, 0x00);
    /// Torque máximo parametrizado (`u16`, em décimos de percentual nominal).
    pub const MAX_TORQUE: (u16, u8) = (0x6072, 0x00);
    /// Limite mínimo de posição por software (`i32` / `f32` escalado).
    pub const SOFTWARE_POSITION_LIMIT_MIN: (u16, u8) = (0x607D, 0x01);
    /// Limite máximo de posição por software (`i32` / `f32` escalado).
    pub const SOFTWARE_POSITION_LIMIT_MAX: (u16, u8) = (0x607D, 0x02);
    /// Velocidade máxima de perfil (`u32`).
    pub const MAX_PROFILE_VELOCITY: (u16, u8) = (0x607F, 0x00);
    /// Temperatura interna do estágio de potência (`f32` em °C).
    pub const DRIVE_TEMPERATURE_C: (u16, u8) = (0x2001, 0x01);
}

/// Endereço de um objeto no dicionário CoE de um escravo específico.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SdoAddress {
    pub joint: JointId,
    pub index: u16,
    pub subindex: u8,
}

/// Valor escalar transportado em transações SDO.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SdoValue {
    U8(u8),
    I8(i8),
    U16(u16),
    U32(u32),
    I32(i32),
    F32(f32),
    Text(String),
}

/// Operação solicitada no canal SDO assíncrono.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SdoOperation {
    Read,
    Write(SdoValue),
}

/// Requisição SDO enfileirada por clientes de diagnóstico ou parametrização.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SdoRequest {
    pub request_id: u64,
    pub address: SdoAddress,
    pub operation: SdoOperation,
}

/// Resposta produzida após a execução de uma transação SDO no escravo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SdoResponse {
    pub request_id: u64,
    pub address: SdoAddress,
    pub result: Result<Option<SdoValue>, SdoError>,
}

/// Erros de protocolo ou fila no canal SDO.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum SdoError {
    #[error("fila SDO cheia (capacidade {capacity})")]
    QueueFull { capacity: usize },
    #[error("objeto CoE 0x{index:04X}:0x{subindex:02X} inexistente no escravo")]
    ObjectNotFound { index: u16, subindex: u8 },
    #[error("objeto CoE 0x{index:04X}:0x{subindex:02X} é somente leitura")]
    ReadOnlyObject { index: u16, subindex: u8 },
    #[error("escravo inacessível durante transação SDO")]
    SlaveUnreachable,
}

/// Fila assíncrona limitada para desacoplar transações SDO do laço RT PDO de 1 kHz.
pub struct SdoChannel {
    capacity: usize,
    requests: Mutex<VecDeque<SdoRequest>>,
    responses: Mutex<VecDeque<SdoResponse>>,
}

impl SdoChannel {
    /// Cria um canal SDO com capacidade limitada de requisições e respostas pendentes.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            requests: Mutex::new(VecDeque::with_capacity(cap)),
            responses: Mutex::new(VecDeque::with_capacity(cap)),
        }
    }

    /// Enfileira uma requisição SDO sem bloquear o laço de controle.
    pub fn enqueue(&self, request: SdoRequest) -> Result<(), SdoError> {
        let mut queue = self.requests.lock().expect("trava SDO não envenenada");
        if queue.len() >= self.capacity {
            return Err(SdoError::QueueFull {
                capacity: self.capacity,
            });
        }
        queue.push_back(request);
        Ok(())
    }

    /// Tenta retirar a próxima requisição SDO pendente sem bloquear.
    pub fn try_pop_request(&self) -> Option<SdoRequest> {
        let mut queue = self.requests.try_lock().ok()?;
        queue.pop_front()
    }

    /// Publica a resposta de uma requisição SDO processada.
    pub fn push_response(&self, response: SdoResponse) {
        let mut queue = self.responses.lock().expect("trava SDO não envenenada");
        if queue.len() >= self.capacity {
            queue.pop_front();
        }
        queue.push_back(response);
    }

    /// Lê a próxima resposta SDO disponível sem bloquear.
    pub fn try_pop_response(&self) -> Option<SdoResponse> {
        let mut queue = self.responses.try_lock().ok()?;
        queue.pop_front()
    }
}
