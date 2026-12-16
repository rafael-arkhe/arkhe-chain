#![forbid(unsafe_code)]
//! `arkhe-evidential-daemon`: daemon evidencial isolado fora do processo para `arkhe-wormgraph`.

pub mod protocol;

use crate::protocol::{
    AnchorCommitment, AnchorProof, DaemonReceiptSigner, EvidentialError, EvidentialIpcCommand,
    EvidentialIpcResponse, EvidentialPeerPolicy, EvidentialReceipt, EvidenceAnchor,
};
use arkhe_core::evidence::EvidenceEnvelope;
use std::path::Path;
use std::sync::Arc;

/// Signatário `ML-DSA-65` (FIPS 204) do daemon evidencial.
pub struct MlDsa65DaemonSigner {
    _private: (),
}

impl MlDsa65DaemonSigner {
    pub fn from_seed_hex(_seed_hex: &str) -> Result<Self, EvidentialError> {
        Err(EvidentialError::InvalidMlDsaKey(
            "não implementado (etapa 1: esquema e traits)".into(),
        ))
    }

    pub fn from_seed_hex_with_pinned_pk(
        _seed_hex: &str,
        _pinned_pk_hex: &str,
    ) -> Result<Self, EvidentialError> {
        Err(EvidentialError::InvalidMlDsaKey(
            "não implementado (etapa 1: esquema e traits)".into(),
        ))
    }
}

impl DaemonReceiptSigner for MlDsa65DaemonSigner {
    fn public_key_hex(&self) -> String {
        unimplemented!("etapa 1: esquema e traits")
    }

    fn sign_receipt(
        &self,
        _record_hash_hex: &str,
        _mmr_root_hex: &str,
        _mmr_leaf_count: u64,
        _wal_sequence: u64,
        _anchor_id: &str,
        _anchor_proof_digest_hex: &str,
    ) -> Result<EvidentialReceipt, EvidentialError> {
        unimplemented!("etapa 1: esquema e traits")
    }
}

/// Verificador de recibos com chave pública `ML-DSA-65` obrigatoriamente fixada.
#[derive(Debug, Clone)]
pub struct PinnedMlDsa65Verifier {
    _pinned_pk_hex: String,
}

impl PinnedMlDsa65Verifier {
    pub fn from_public_key_hex(pk_hex: &str) -> Result<Self, EvidentialError> {
        Ok(Self {
            _pinned_pk_hex: pk_hex.to_string(),
        })
    }

    pub fn verify_receipt(&self, _receipt: &EvidentialReceipt) -> Result<(), EvidentialError> {
        Err(EvidentialError::InvalidSignature(
            "não implementado (etapa 1: esquema e traits)".into(),
        ))
    }
}

/// Valida uma `AnchorProof` contra `AnchorCommitment` e chave pública `ML-DSA-65` fixada da âncora.
pub fn verify_anchor_proof(
    _commitment: &AnchorCommitment,
    _proof: &AnchorProof,
    _pinned_anchor_pk_hex: &str,
) -> Result<(), EvidentialError> {
    Err(EvidentialError::InvalidAnchorProof(
        "não implementado (etapa 1: esquema e traits)".into(),
    ))
}

/// Motor evidencial do daemon envolvendo `WormGraph`, WAL durável, âncora e assinador `ML-DSA-65`.
pub struct EvidentialDaemonEngine;

impl EvidentialDaemonEngine {
    pub async fn open(
        _wal_path: &Path,
        _peer_policy: EvidentialPeerPolicy,
        _signer: Arc<dyn DaemonReceiptSigner>,
        _anchor: Arc<dyn EvidenceAnchor>,
        _pinned_anchor_pk_hex: String,
    ) -> Result<Self, EvidentialError> {
        Err(EvidentialError::Wal(
            "não implementado (etapa 1: esquema e traits)".into(),
        ))
    }

    pub async fn handle_command(
        &self,
        _creds: crate::protocol::EvidentialPeerCredentials,
        _cmd: EvidentialIpcCommand,
    ) -> EvidentialIpcResponse {
        unimplemented!("etapa 1: esquema e traits")
    }
}

/// Cliente IPC que exige verificação de chave `ML-DSA-65` fixada em todo recibo recebido.
pub struct EvidentialDaemonClient {
    _socket_path: std::path::PathBuf,
    _verifier: PinnedMlDsa65Verifier,
}

impl EvidentialDaemonClient {
    pub fn new(socket_path: impl AsRef<Path>, pinned_daemon_pk_hex: &str) -> Result<Self, EvidentialError> {
        Ok(Self {
            _socket_path: socket_path.as_ref().to_path_buf(),
            _verifier: PinnedMlDsa65Verifier::from_public_key_hex(pinned_daemon_pk_hex)?,
        })
    }

    pub async fn append_evidence(
        &self,
        _envelope: EvidenceEnvelope,
    ) -> Result<EvidentialIpcResponse, EvidentialError> {
        Err(EvidentialError::Protocol(
            "não implementado (etapa 1: esquema e traits)".into(),
        ))
    }

    pub async fn get_evidence(
        &self,
        _record_hash_hex: &str,
    ) -> Result<EvidentialIpcResponse, EvidentialError> {
        Err(EvidentialError::Protocol(
            "não implementado (etapa 1: esquema e traits)".into(),
        ))
    }

    pub async fn status(&self) -> Result<EvidentialIpcResponse, EvidentialError> {
        Err(EvidentialError::Protocol(
            "não implementado (etapa 1: esquema e traits)".into(),
        ))
    }
}
