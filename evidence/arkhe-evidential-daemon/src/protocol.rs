//! Esquema IPC canônico e fronteiras de traits do `arkhe-evidential-daemon`.
//!
//! Mantém separação estrita entre o plano operacional e o plano evidencial:
//! - Toda operação evidencial atravessa um socket Unix `0o600` autenticado via `SO_PEERCRED` (UID e PID).
//! - Todo recibo de commit é assinado com chave `ML-DSA-65` (FIPS 204) fixada sob contexto não vazio.
//! - Toda ancoragem ocorre antes da gravação definitiva no WAL com rollback atômico em caso de falha.

use arkhe_core::{evidence::EvidenceEnvelope, Digest32};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Contexto FIPS 204 canônico e não vazio para assinaturas `ML-DSA-65` do daemon evidencial.
pub const FIPS204_RECEIPT_CONTEXT: &[u8] = b"AKG:EVIDENTIAL-DAEMON:RECEIPT:v1";

/// Contexto FIPS 204 canônico e não vazio para provas da autoridade de ancoragem.
pub const FIPS204_ANCHOR_CONTEXT: &[u8] = b"AKG:EVIDENTIAL-DAEMON:ANCHOR:v1";

/// Domínio BLAKE3 para o resumo canônico de compromissos de ancoragem.
pub const ANCHOR_PROOF_DOMAIN: &[u8] = b"AKG:EVIDENTIAL-DAEMON:ANCHOR-PROOF:v1\0";

/// Domínio BLAKE3 para o payload assinado de `EvidentialReceipt`.
pub const RECEIPT_SIGNING_DOMAIN: &[u8] = b"AKG:EVIDENTIAL-DAEMON:RECEIPT-PAYLOAD:v1\0";

pub const CODE_OK: &str = "OK";
pub const CODE_UNAUTHORIZED_PEER_UID: &str = "UNAUTHORIZED_PEER_UID";
pub const CODE_UNAUTHORIZED_PEER_PID: &str = "UNAUTHORIZED_PEER_PID";
pub const CODE_PEER_CRED_UNAVAILABLE: &str = "PEER_CRED_UNAVAILABLE";
pub const CODE_INVALID_REQUEST: &str = "INVALID_REQUEST";
pub const CODE_ENVELOPE_REJECTED: &str = "ENVELOPE_REJECTED";
pub const CODE_ANCHOR_FAILED_WAL_ROLLED_BACK: &str = "ANCHOR_FAILED_WAL_ROLLED_BACK";
pub const CODE_WAL_PERSIST_FAILED: &str = "WAL_PERSIST_FAILED";
pub const CODE_SIGNING_FAILED: &str = "SIGNING_FAILED";
pub const CODE_PERSISTENCE_OVERLOADED: &str = "PERSISTENCE_OVERLOADED";
pub const CODE_WRITE_BACKPRESSURE: &str = "WRITE_BACKPRESSURE";

/// Erros fail-closed da fronteira do `arkhe-evidential-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EvidentialError {
    #[error("política de UIDs SO_PEERCRED vazia: ao menos um UID autorizado é obrigatório")]
    EmptyAllowedUids,
    #[error("política de PIDs SO_PEERCRED inválida: lista não pode conter PID <= 0")]
    InvalidAllowedPids,
    #[error("UID de peer não autorizado via SO_PEERCRED: {uid}")]
    UnauthorizedPeerUid { uid: u32 },
    #[error("PID de peer ausente ou não autorizado via SO_PEERCRED: {pid:?}")]
    UnauthorizedPeerPid { pid: Option<i32> },
    #[error("chave ML-DSA-65 ausente ou inválida: {0}")]
    InvalidMlDsaKey(String),
    #[error("chave pública ML-DSA-65 não corresponde à chave fixada esperada")]
    UntrustedSigningKey,
    #[error("assinatura ML-DSA-65 inválida ou contexto FIPS 204 divergente: {0}")]
    InvalidSignature(String),
    #[error("falha de ancoragem (WAL revertido atomicamente): {0}")]
    AnchorFailed(String),
    #[error("falha na reconciliação de âncora na inicialização: {0}")]
    AnchorReconciliationFailed(String),
    #[error("prova de ancoragem forjável ou inválida rejeitada em modo fail-closed: {0}")]
    InvalidAnchorProof(String),
    #[error("arquivo WAL em formato legado NDJSON ou não-SQLite em '{path}': migre os registros existentes ou aponte `--wal-path` para um banco de dados SQLite válido")]
    LegacyWalFormat { path: String },
    #[error("falha de WAL evidencial: {0}")]
    Wal(String),
    #[error("fila de persistência evidencial saturada (fail-closed, capacidade {capacity})")]
    PersistenceOverloaded { capacity: usize },
    #[error("actor de persistência evidencial indisponível (fail-closed): {0}")]
    PersistenceUnavailable(String),
    #[error("falha de I/O IPC: {0}")]
    Io(String),
    #[error("falha de protocolo IPC: {0}")]
    Protocol(String),
}

/// Credenciais autenticadas pelo kernel via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidentialPeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

/// Política fail-closed de controle de acesso por `SO_PEERCRED` (UID obrigatório + PID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidentialPeerPolicy {
    allowed_uids: Vec<u32>,
    allowed_pids: Option<Vec<i32>>,
}

impl EvidentialPeerPolicy {
    pub fn new(
        allowed_uids: Vec<u32>,
        allowed_pids: Option<Vec<i32>>,
    ) -> Result<Self, EvidentialError> {
        if allowed_uids.is_empty() {
            return Err(EvidentialError::EmptyAllowedUids);
        }
        if let Some(ref pids) = allowed_pids {
            if pids.is_empty() || pids.iter().any(|&p| p <= 0) {
                return Err(EvidentialError::InvalidAllowedPids);
            }
        }
        Ok(Self {
            allowed_uids,
            allowed_pids,
        })
    }

    pub fn allowed_uids(&self) -> &[u32] {
        &self.allowed_uids
    }

    pub fn allowed_pids(&self) -> Option<&[i32]> {
        self.allowed_pids.as_deref()
    }

    pub fn authorize(&self, creds: EvidentialPeerCredentials) -> Result<(), EvidentialError> {
        if !self.allowed_uids.contains(&creds.uid) {
            return Err(EvidentialError::UnauthorizedPeerUid { uid: creds.uid });
        }
        let Some(pid) = creds.pid.filter(|&p| p > 0) else {
            return Err(EvidentialError::UnauthorizedPeerPid { pid: creds.pid });
        };
        if let Some(ref allowed) = self.allowed_pids {
            if !allowed.contains(&pid) {
                return Err(EvidentialError::UnauthorizedPeerPid { pid: Some(pid) });
            }
        }
        Ok(())
    }
}

/// Comandos IPC aceitos pelo `arkhe-evidential-daemon` em linha única JSON (NDJSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvidentialIpcCommand {
    AppendEvidence { envelope: EvidenceEnvelope },
    GetEvidence { record_hash_hex: String },
    Status,
    Health,
}

/// Compromisso submetido à âncora externa ANTES de efetivar a gravação no WAL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorCommitment {
    pub record_hash: Digest32,
    pub prospective_mmr_root: Digest32,
    pub prospective_leaf_count: u64,
    pub wal_sequence: u64,
}

/// Prova criptográfica retornada pela âncora externa antes do commit no WAL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorProof {
    pub anchor_id: String,
    pub record_hash_hex: String,
    pub mmr_root_hex: String,
    pub leaf_count: u64,
    pub proof_digest_hex: String,
    pub authority_public_key_hex: String,
    pub fips204_context_hex: String,
    pub authority_signature_hex: String,
}

impl AnchorProof {
    /// Calcula o digest canônico esperado ligando `AnchorCommitment` e `anchor_id`.
    pub fn expected_proof_digest(commitment: &AnchorCommitment, anchor_id: &str) -> Digest32 {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&(anchor_id.len() as u64).to_le_bytes());
        buf.extend_from_slice(anchor_id.as_bytes());
        buf.extend_from_slice(&commitment.record_hash.0);
        buf.extend_from_slice(&commitment.prospective_mmr_root.0);
        buf.extend_from_slice(&commitment.prospective_leaf_count.to_le_bytes());
        buf.extend_from_slice(&commitment.wal_sequence.to_le_bytes());
        Digest32::blake3(ANCHOR_PROOF_DOMAIN, &buf)
    }

    /// Bytes canônicos assinados pela autoridade de ancoragem sob `FIPS204_ANCHOR_CONTEXT`.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(ANCHOR_PROOF_DOMAIN);
        buf.extend_from_slice(&(self.anchor_id.len() as u64).to_le_bytes());
        buf.extend_from_slice(self.anchor_id.as_bytes());
        buf.extend_from_slice(self.record_hash_hex.as_bytes());
        buf.push(0);
        buf.extend_from_slice(self.mmr_root_hex.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&self.leaf_count.to_le_bytes());
        buf.extend_from_slice(self.proof_digest_hex.as_bytes());
        buf
    }
}

/// Recibo evidencial assinado pelo daemon com chave `ML-DSA-65` fixada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidentialReceipt {
    pub record_hash_hex: String,
    pub mmr_root_hex: String,
    pub mmr_leaf_count: u64,
    pub wal_sequence: u64,
    pub anchor_id: String,
    pub anchor_proof_digest_hex: String,
    pub signer_public_key_hex: String,
    pub fips204_context_hex: String,
    pub signature_hex: String,
}

impl EvidentialReceipt {
    /// Bytes canônicos assinados pelo daemon sob `FIPS204_RECEIPT_CONTEXT`.
    pub fn canonical_signing_payload(
        record_hash_hex: &str,
        mmr_root_hex: &str,
        mmr_leaf_count: u64,
        wal_sequence: u64,
        anchor_id: &str,
        anchor_proof_digest_hex: &str,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(record_hash_hex.as_bytes());
        buf.push(0);
        buf.extend_from_slice(mmr_root_hex.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&mmr_leaf_count.to_le_bytes());
        buf.extend_from_slice(&wal_sequence.to_le_bytes());
        buf.extend_from_slice(&(anchor_id.len() as u64).to_le_bytes());
        buf.extend_from_slice(anchor_id.as_bytes());
        buf.push(0);
        buf.extend_from_slice(anchor_proof_digest_hex.as_bytes());
        Digest32::blake3(RECEIPT_SIGNING_DOMAIN, &buf).0
    }
}

/// Resposta IPC retornada pelo `arkhe-evidential-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidentialIpcResponse {
    pub ok: bool,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_pid: Option<i32>,
    pub mmr_root_hex: String,
    pub mmr_len: usize,
    pub wal_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<EvidenceEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<EvidentialReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Entrada persistida atomicamente no WAL evidencial somente após ancoragem verificada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalEntry {
    pub wal_sequence: u64,
    pub envelope: EvidenceEnvelope,
    pub anchor_proof: AnchorProof,
    pub receipt: EvidentialReceipt,
}

/// Resumo do estado comprometido no topo do WAL evidencial usado para reconciliação de âncoras.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalTip {
    pub wal_sequence: u64,
    pub record_hash: Option<Digest32>,
    pub mmr_root: Option<Digest32>,
}

/// Resultado da reconciliação de registros de âncora órfãos na inicialização do daemon.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorReconciliationReport {
    pub retained_anchors: u64,
    pub reconciled_orphans: u64,
}

/// Fronteira de ancoragem obrigatória executada ANTES da persistência no WAL.
#[async_trait]
pub trait EvidenceAnchor: Send + Sync {
    async fn anchor_commitment(
        &self,
        commitment: &AnchorCommitment,
    ) -> Result<AnchorProof, EvidentialError>;

    /// Reconcilia registros de âncora órfãos ou truncados na inicialização contra o topo
    /// comprometido no WAL evidencial.
    async fn reconcile_with_wal_tip(
        &self,
        _tip: &WalTip,
    ) -> Result<AnchorReconciliationReport, EvidentialError> {
        Ok(AnchorReconciliationReport::default())
    }

    /// Verifica a acessibilidade e integridade básica do ledger de ancoragem contra o topo do WAL.
    async fn probe_health(&self, _tip: &WalTip) -> Result<(), EvidentialError> {
        Ok(())
    }
}

/// Fronteira de assinatura de recibos do daemon com chave `ML-DSA-65` fixada.
pub trait DaemonReceiptSigner: Send + Sync {
    fn public_key_hex(&self) -> String;
    fn sign_receipt(
        &self,
        record_hash_hex: &str,
        mmr_root_hex: &str,
        mmr_leaf_count: u64,
        wal_sequence: u64,
        anchor_id: &str,
        anchor_proof_digest_hex: &str,
    ) -> Result<EvidentialReceipt, EvidentialError>;
}

/// Fronteira de persistência transacional durável do WAL evidencial, independente de framing NDJSON.
pub trait EvidentialWalStore: Send + Sync {
    /// Carrega todas as entradas comprometidas em ordem crescente estrita de `wal_sequence`.
    fn load_entries(&self) -> Result<Vec<WalEntry>, EvidentialError>;
    /// Persiste atomicamente uma entrada em transação durável, rejeitando sequências duplicadas
    /// ou não contíguas em modo fail-closed.
    fn append_atomic(&self, entry: &WalEntry) -> Result<(), EvidentialError>;
    /// Retorna a quantidade total de entradas comprometidas no WAL.
    fn len(&self) -> Result<u64, EvidentialError>;
    /// Retorna o topo comprometido no WAL para reconciliação de âncoras na inicialização.
    fn wal_tip(&self) -> Result<WalTip, EvidentialError> {
        let entries = self.load_entries()?;
        let Some(last) = entries.last() else {
            return Ok(WalTip {
                wal_sequence: 0,
                record_hash: None,
                mmr_root: None,
            });
        };
        let mmr_root = hex::decode(last.receipt.mmr_root_hex.trim())
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .map(Digest32);
        Ok(WalTip {
            wal_sequence: last.wal_sequence,
            record_hash: Some(last.envelope.record_hash),
            mmr_root,
        })
    }
    fn is_empty(&self) -> Result<bool, EvidentialError> {
        Ok(self.len()? == 0)
    }
}
