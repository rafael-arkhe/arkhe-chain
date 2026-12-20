//! Contrato puro de sondas pós-efeito determinísticas (`EffectProbe`).
//!
//! Verifica o estado real do alvo externo após a execução mediada pela barreira
//! `barrier -> world`, rejeitando qualquer dependência de auto-relato do agente.

use arkhe_barrier::SignedWorkerExecutionRecord;
use arkhe_state::{CheckpointStatus, DurableCheckpointRecord};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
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

fn compute_probe_evidence_digest(
    observed: &ObservedPostState,
    expected_summary: &str,
    verified: bool,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"AKG:PROBES:POST_EFFECT:v1\0");
    hasher.update(&[u8::from(verified)]);
    hasher.update(expected_summary.as_bytes());
    hasher.update(b"\0");
    let obs_bytes = serde_json::to_vec(observed).expect("estado observado serializável");
    hasher.update(&obs_bytes);
    *hasher.finalize().as_bytes()
}

/// Sonda determinística de sistema de arquivos que lê os bytes reais do alvo externo
/// no disco e calcula seu digest BLAKE3, ignorando qualquer auto-relato do agente.
#[derive(Debug, Default, Clone, Copy)]
pub struct FilesystemEffectProbe;

impl EffectProbe for FilesystemEffectProbe {
    fn probe(&self, target: &ProbeTarget, expected: &ExpectedPostState) -> ProbeVerdict {
        let ProbeTarget::FilesystemPath { path } = target else {
            return ProbeVerdict::Unreachable {
                reason: "FilesystemEffectProbe suporta apenas ProbeTarget::FilesystemPath".into(),
            };
        };

        let observed = match fs::read(path) {
            Ok(bytes) => {
                let digest_hex = blake3::hash(&bytes).to_hex().to_string();
                ObservedPostState {
                    target: target.clone(),
                    exists: true,
                    observed_digest_hex: Some(digest_hex),
                    observed_bytes_len: bytes.len(),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => ObservedPostState {
                target: target.clone(),
                exists: false,
                observed_digest_hex: None,
                observed_bytes_len: 0,
            },
            Err(err) => {
                return ProbeVerdict::Unreachable {
                    reason: format!("falha ao ler alvo externo {}: {err}", path.display()),
                };
            }
        };

        let (matched, expected_summary) = match expected {
            ExpectedPostState::Absent => (!observed.exists, "absent".to_string()),
            ExpectedPostState::ContentDigest { blake3_hex } => {
                let expected_norm = blake3_hex.to_ascii_lowercase();
                let ok = observed.exists
                    && observed.observed_digest_hex.as_deref() == Some(expected_norm.as_str());
                (ok, format!("digest:{expected_norm}"))
            }
            ExpectedPostState::ExactBytes(expected_bytes) => {
                let expected_hex = blake3::hash(expected_bytes).to_hex().to_string();
                let ok = observed.exists
                    && observed.observed_bytes_len == expected_bytes.len()
                    && observed.observed_digest_hex.as_deref() == Some(expected_hex.as_str());
                (
                    ok,
                    format!("bytes(len={},digest={expected_hex})", expected_bytes.len()),
                )
            }
        };

        let evidence_digest = compute_probe_evidence_digest(&observed, &expected_summary, matched);
        if matched {
            ProbeVerdict::Verified {
                observed,
                evidence_digest,
            }
        } else {
            ProbeVerdict::Mismatch {
                expected_summary,
                observed,
                evidence_digest,
            }
        }
    }
}

/// Verifica ponta a ponta que:
/// 1. O [`SignedWorkerExecutionRecord`] foi assinado validamente pela chave Ed25519 da barreira;
/// 2. O estado real do alvo externo observado por `probe` corresponde a `expected`;
/// 3. Quando o efeito não é `Absent`, o digest observado no mundo real coincide com o
///    `worker.output_digest` registrado pela barreira (bloqueando auto-relatos forjados).
pub fn verify_mediated_effect_against_world(
    record: &SignedWorkerExecutionRecord,
    barrier_verifying_key: &[u8; 32],
    probe: &dyn EffectProbe,
    target: &ProbeTarget,
    expected: &ExpectedPostState,
) -> Result<ProbeVerdict, ProbeError> {
    record
        .verify(barrier_verifying_key)
        .map_err(|err| ProbeError::InvalidExecutionRecord(err.to_string()))?;

    match probe.probe(target, expected) {
        ProbeVerdict::Verified {
            observed,
            evidence_digest,
        } => {
            if !matches!(expected, ExpectedPostState::Absent) {
                let recorded_output_hex = hex::encode(record.worker.output_digest.0);
                if observed.observed_digest_hex.as_deref() != Some(recorded_output_hex.as_str()) {
                    return Err(ProbeError::PostEffectMismatch {
                        expected_summary: format!("worker.output_digest={recorded_output_hex}"),
                        observed,
                    });
                }
            }
            Ok(ProbeVerdict::Verified {
                observed,
                evidence_digest,
            })
        }
        ProbeVerdict::Mismatch {
            expected_summary,
            observed,
            ..
        } => Err(ProbeError::PostEffectMismatch {
            expected_summary,
            observed,
        }),
        ProbeVerdict::Unreachable { reason } => Err(ProbeError::TargetUnreachable(reason)),
    }
}

/// Verifica consistência entre um checkpoint durável (`arkhe-state`) e o alvo externo real.
///
/// Para checkpoints `RolledBack`, exige que o alvo externo satisfaça o estado pós-compensação
/// (ex.: `ExpectedPostState::Absent`); para `Completed`, exige correspondência com `expected`.
pub fn verify_durable_checkpoint_against_world(
    record: &DurableCheckpointRecord,
    probe: &dyn EffectProbe,
    target: &ProbeTarget,
    expected: &ExpectedPostState,
) -> Result<ProbeVerdict, ProbeError> {
    record
        .checkpoint
        .verify_checksum()
        .map_err(|err| ProbeError::InvalidExecutionRecord(err.to_string()))?;

    match record.checkpoint.status {
        CheckpointStatus::Completed | CheckpointStatus::RolledBack => {
            match probe.probe(target, expected) {
                verdict @ ProbeVerdict::Verified { .. } => Ok(verdict),
                ProbeVerdict::Mismatch {
                    expected_summary,
                    observed,
                    ..
                } => Err(ProbeError::PostEffectMismatch {
                    expected_summary,
                    observed,
                }),
                ProbeVerdict::Unreachable { reason } => Err(ProbeError::TargetUnreachable(reason)),
            }
        }
        other => Err(ProbeError::InvalidExecutionRecord(format!(
            "checkpoint em estado {:?} não pode ser declarado verificado no alvo externo",
            other
        ))),
    }
}
