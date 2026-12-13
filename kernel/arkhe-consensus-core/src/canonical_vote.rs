//! Payload determinístico de assinatura para um voto de rodada de validador.

use serde::{Deserialize, Serialize};

/// Único identificador de cadeia aceito em um voto canônico.
pub const CANONICAL_CHAIN_ID: &str = "arkhe-chain";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoteType {
    Prevote,
    Precommit,
}

/// Campos ordenados serializados manualmente para que dois validadores
/// vinculando os mesmos fatos produzam exatamente os mesmos `sign_bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalVote {
    pub chain_id: String,
    pub height: u64,
    pub part: String,
    pub round: u32,
    pub block_id: Option<[u8; 32]>,
    pub timestamp_ms: u64,
    pub vote_type: VoteType,
}

impl CanonicalVote {
    pub fn new(
        part: impl Into<String>,
        height: u64,
        round: u32,
        block_id: Option<[u8; 32]>,
        timestamp_ms: u64,
        vote_type: VoteType,
    ) -> Self {
        Self {
            chain_id: CANONICAL_CHAIN_ID.to_string(),
            height,
            part: part.into(),
            round,
            block_id,
            timestamp_ms,
            vote_type,
        }
    }

    /// Objeto JSON com chaves ordenadas lexicograficamente, sem espaços insignificantes.
    pub fn sign_bytes(&self) -> Vec<u8> {
        let bid = match &self.block_id {
            Some(h) => hex32(h),
            None => "nil".to_string(),
        };
        let vt = match self.vote_type {
            VoteType::Prevote => "prevote",
            VoteType::Precommit => "precommit",
        };
        format!(
            "{{\"block_id\":\"{bid}\",\"chain_id\":\"{}\",\"height\":{},\"part\":\"{}\",\"round\":{},\"timestamp_ms\":{},\"vote_type\":\"{vt}\"}}",
            self.chain_id, self.height, self.part, self.round, self.timestamp_ms
        )
        .into_bytes()
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:CHAIN:CANONICAL-VOTE:v1\0");
        hasher.update(&self.sign_bytes());
        *hasher.finalize().as_bytes()
    }
}

fn hex32(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}
