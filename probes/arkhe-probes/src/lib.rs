//! Contrato puro de sondas pós-efeito determinísticas (`EffectProbe`).
//!
//! Verifica o estado real do alvo externo após a execução mediada pela barreira
//! `barrier -> world`, rejeitando qualquer dependência de auto-relato do agente.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

/// Alvo externo concreto inspecionado diretamente por uma [`EffectProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeTarget {
    /// Caminho real no sistema de arquivos inspecionado fora do processo do agente.
    FilesystemPath { path: PathBuf },
    /// Recurso externo endereçado por namespace e identificador.
    ExternalResource {
        namespace: String,
        resource_id: String,
    },
}

/// Estado pós-efeito esperado no alvo externo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpectedPostState {
    /// Digest BLAKE3 em hexadecimal minúsculo (64 caracteres) esperado no alvo externo.
    ContentDigest { blake3_hex: String },
    /// Conteúdo binário exato esperado no alvo externo.
    ExactBytes(Vec<u8>),
    /// Alvo externo deve estar ausente (ex.: após rollback compensatório ou rejeição fail-closed).
    Absent,
}

/// Estado real observado diretamente no alvo externo (independente de auto-relato do agente).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedPostState {
    pub target: ProbeTarget,
    pub exists: bool,
    pub observed_digest_hex: Option<String>,
    pub observed_bytes_len: usize,
}

/// Veredito determinístico emitido por uma [`EffectProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeVerdict {
    /// Estado real do alvo externo corresponde integralmente ao estado esperado.
    Verified {
        observed: ObservedPostState,
        evidence_digest: [u8; 32],
    },
    /// Estado real do alvo externo diverge do esperado (detecta auto-relato falso ou efeito incompleto).
    Mismatch {
        expected_summary: String,
        observed: ObservedPostState,
        evidence_digest: [u8; 32],
    },
    /// Alvo externo não pôde ser inspecionado com segurança (fail-closed).
    Unreachable { reason: String },
}

/// Erro fail-closed de verificação pós-efeito.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// Assinatura ou integridade do `SignedWorkerExecutionRecord` inválida.
    InvalidExecutionRecord(String),
    /// Estado real do alvo externo diverge do esperado ou do `output_digest` registrado.
    PostEffectMismatch {
        expected_summary: String,
        observed: ObservedPostState,
    },
    /// Sonda não conseguiu inspecionar o alvo externo.
    TargetUnreachable(String),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidExecutionRecord(msg) => {
                write!(f, "registro de execução assinado inválido: {msg}")
            }
            Self::PostEffectMismatch {
                expected_summary,
                observed,
            } => write!(
                f,
                "divergência pós-efeito no alvo {:?}: esperado {expected_summary}, observado exists={} digest={:?}",
                observed.target, observed.exists, observed.observed_digest_hex
            ),
            Self::TargetUnreachable(msg) => write!(f, "alvo externo inacessível: {msg}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// Contrato puro de sonda pós-efeito determinística sobre alvos externos reais.
pub trait EffectProbe: Send + Sync {
    /// Inspeciona o estado real de `target` e compara deterministicamente com `expected`.
    fn probe(&self, target: &ProbeTarget, expected: &ExpectedPostState) -> ProbeVerdict;
}
