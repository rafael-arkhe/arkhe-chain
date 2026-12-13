//! Contratos de handshake autenticado por `SO_PEERCRED` sobre Unix domain socket
//! para negociação segura da região de memória compartilhada (`ShmActuatorRing`).

use serde::{Deserialize, Serialize};

/// Solicitação de handshake enviada pelo produtor (`arkhe-kernel`) ao `arkhe-safety-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShmHandshakeRequest {
    pub protocol_version: u16,
    pub producer_pid: u32,
}

/// Resposta autenticada do `arkhe-safety-daemon` confirmando o caminho SHM e parâmetros do anel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShmHandshakeResponse {
    pub shm_path: String,
    pub protocol_version: u16,
    pub ring_capacity: u32,
    pub envelope_size: u32,
    pub verifying_key_fingerprint: Option<String>,
}
