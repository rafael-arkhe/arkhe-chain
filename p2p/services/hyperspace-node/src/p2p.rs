use arkhe_afir::AfirReceipt;
use arkhe_core::Digest32;
use arkhe_crypto::{CryptoError, DistributedHybridSignature, MlDsa65KeyPair, MlDsa65PublicKey};
use arkhe_hyperspace_sdk::DagBlock;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Snapshot of the AFiR replay guard state exchanged on DAG broadcasts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfirReplaySnapshot {
    pub tracked_entries: usize,
}

/// Maximum serialized P2P frame size (4 MiB) to prevent unbounded allocation DoS.
pub const MAX_P2P_FRAME_BYTES: usize = 4 * 1024 * 1024;

const FRAME_DOMAIN_SEPARATOR: &[u8] = b"ARKHE-P2P-FRAME-V1:";
const MMR_ANCHOR_DOMAIN: &[u8] = b"ARKHE:MMR_ANCHOR_COMMITMENT:v1:";

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("Erro de I/O na camada P2P: {0}")]
    Io(#[from] std::io::Error),
    #[error("Erro de serialização na camada P2P: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Frame P2P excede o limite máximo permitido ({size} > {max} bytes)")]
    FrameTooLarge { size: usize, max: usize },
    #[error("Chave pública Ed25519 inválida no frame P2P")]
    InvalidPublicKey,
    #[error("Assinatura Ed25519 inválida no frame P2P")]
    InvalidSignature,
    #[error("Identidade do peer não corresponde à chave pública esperada")]
    PeerIdentityMismatch,
    #[error("Peer ou cliente não autorizado: {0}")]
    UnauthorizedSender(String),
    #[error("Requisição rejeitada pelo nó remoto: {0}")]
    RemoteRejected(String),
}

/// Envelope de transporte autenticado assinado com a chave de identidade Ed25519 do remetente.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedP2pFrame {
    pub sender_id: String,
    pub sender_pubkey: [u8; 32],
    pub timestamp_secs: u64,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

fn frame_signing_bytes(
    sender_id: &str,
    sender_pubkey: &[u8; 32],
    timestamp_secs: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        FRAME_DOMAIN_SEPARATOR.len() + 4 + sender_id.len() + 32 + 8 + 4 + payload.len(),
    );
    buf.extend_from_slice(FRAME_DOMAIN_SEPARATOR);
    buf.extend_from_slice(&(sender_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(sender_id.as_bytes());
    buf.extend_from_slice(sender_pubkey);
    buf.extend_from_slice(&timestamp_secs.to_be_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Cria um frame P2P assinado com Ed25519 vinculando `timestamp_secs` ao payload.
pub fn sign_frame(
    sender_id: &str,
    signing_key: &SigningKey,
    payload: Vec<u8>,
    timestamp_secs: u64,
) -> SignedP2pFrame {
    let sender_pubkey = signing_key.verifying_key().to_bytes();
    let msg = frame_signing_bytes(sender_id, &sender_pubkey, timestamp_secs, &payload);
    let sig = signing_key.sign(&msg);
    SignedP2pFrame {
        sender_id: sender_id.to_string(),
        sender_pubkey,
        timestamp_secs,
        payload,
        signature: sig.to_bytes().to_vec(),
    }
}

/// Verifica a assinatura Ed25519 sobre um [`SignedP2pFrame`], incluindo `timestamp_secs`.
pub fn verify_frame(frame: &SignedP2pFrame) -> Result<(), P2pError> {
    let verifying_key =
        VerifyingKey::from_bytes(&frame.sender_pubkey).map_err(|_| P2pError::InvalidPublicKey)?;
    let sig_bytes: [u8; 64] = frame
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| P2pError::InvalidSignature)?;
    let signature = Signature::from_bytes(&sig_bytes);
    let msg = frame_signing_bytes(
        &frame.sender_id,
        &frame.sender_pubkey,
        frame.timestamp_secs,
        &frame.payload,
    );
    verifying_key
        .verify(&msg, &signature)
        .map_err(|_| P2pError::InvalidSignature)
}

/// Writes a length-prefixed signed frame to an async stream.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &SignedP2pFrame,
) -> Result<(), P2pError> {
    let encoded = serde_json::to_vec(frame)?;
    if encoded.len() > MAX_P2P_FRAME_BYTES {
        return Err(P2pError::FrameTooLarge {
            size: encoded.len(),
            max: MAX_P2P_FRAME_BYTES,
        });
    }
    let len = (encoded.len() as u32).to_be_bytes();
    writer.write_all(&len).await?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads and verifies a length-prefixed signed frame from an async stream.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<SignedP2pFrame, P2pError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_P2P_FRAME_BYTES {
        return Err(P2pError::FrameTooLarge {
            size: len,
            max: MAX_P2P_FRAME_BYTES,
        });
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let frame: SignedP2pFrame = serde_json::from_slice(&buf)?;
    verify_frame(&frame)?;
    Ok(frame)
}

/// Sends an authenticated request over TCP and verifies the authenticated response.
pub async fn send_authenticated_request<Req, Resp>(
    addr: SocketAddr,
    expected_peer_pubkey: Option<[u8; 32]>,
    sender_id: &str,
    signing_key: &SigningKey,
    request: &Req,
) -> Result<Resp, P2pError>
where
    Req: Serialize,
    Resp: DeserializeOwned,
{
    let mut stream = TcpStream::connect(addr).await?;
    let payload = serde_json::to_vec(request)?;
    let frame = sign_frame(sender_id, signing_key, payload, now_unix_secs());
    write_frame(&mut stream, &frame).await?;

    let resp_frame = read_frame(&mut stream).await?;
    if let Some(expected_key) = expected_peer_pubkey {
        if resp_frame.sender_pubkey != expected_key {
            return Err(P2pError::PeerIdentityMismatch);
        }
    }
    let resp: Resp = serde_json::from_slice(&resp_frame.payload)?;
    Ok(resp)
}

/// Compromisso de raiz MMR móvel L3 ancorado no DAG Mysticeti com assinatura híbrida verificável.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmrAnchorCommitment {
    pub device_id: String,
    pub checkpoint_seq: u64,
    pub bagged_peak_hash: Digest32,
    pub total_leaves: u64,
    pub signature: DistributedHybridSignature,
}

impl MmrAnchorCommitment {
    /// Serialização canônica com separação de domínio assinada pelo dispositivo L3.
    pub fn signing_payload(
        device_id: &str,
        checkpoint_seq: u64,
        bagged_peak_hash: &Digest32,
        total_leaves: u64,
    ) -> Vec<u8> {
        let mut data =
            Vec::with_capacity(MMR_ANCHOR_DOMAIN.len() + 4 + device_id.len() + 8 + 32 + 8);
        data.extend_from_slice(MMR_ANCHOR_DOMAIN);
        data.extend_from_slice(&(device_id.len() as u32).to_be_bytes());
        data.extend_from_slice(device_id.as_bytes());
        data.extend_from_slice(&checkpoint_seq.to_be_bytes());
        data.extend_from_slice(bagged_peak_hash.as_bytes());
        data.extend_from_slice(&total_leaves.to_be_bytes());
        data
    }

    /// Cria e assina um compromisso MMR com chaves híbridas ML-DSA-65 (StrongBox) e Ed25519 (TEE).
    pub fn new_signed(
        device_id: String,
        checkpoint_seq: u64,
        bagged_peak_hash: Digest32,
        total_leaves: u64,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Self {
        let payload =
            Self::signing_payload(&device_id, checkpoint_seq, &bagged_peak_hash, total_leaves);
        let signature = DistributedHybridSignature::sign(pqc_key, ed_key, &payload);
        Self {
            device_id,
            checkpoint_seq,
            bagged_peak_hash,
            total_leaves,
            signature,
        }
    }

    /// Verifica a assinatura híbrida contra as chaves confiáveis fixadas (comportamento fail-closed).
    pub fn verify(
        &self,
        trusted_pqc_keys: &[MlDsa65PublicKey],
        trusted_ed25519_keys: &[[u8; 32]],
    ) -> Result<(), CryptoError> {
        let payload = Self::signing_payload(
            &self.device_id,
            self.checkpoint_seq,
            &self.bagged_peak_hash,
            self.total_leaves,
        );
        self.signature
            .verify_against(&payload, trusted_pqc_keys, trusted_ed25519_keys)
    }
}

/// Payload committed inside a Mysticeti [`DagBlock`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AnchorPayload {
    AfirReceipt(Box<AfirReceipt>),
    MmrRoot(MmrAnchorCommitment),
}

/// Wire messages handled by [`crate::consensus::MysticetiConsensusEngine`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum HyperspaceMessage {
    SubmitAfirAnchor {
        receipt: Box<AfirReceipt>,
    },
    SubmitMmrAnchor {
        commitment: MmrAnchorCommitment,
    },
    DagBlockBroadcast {
        block: DagBlock,
        anchor: AnchorPayload,
        replay_snapshot: AfirReplaySnapshot,
    },
    QueryStatus,
}

/// Responses returned by [`crate::consensus::MysticetiConsensusEngine`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum HyperspaceResponse {
    Anchored {
        block_hash: Digest32,
        round: u64,
        peer_acks: usize,
    },
    Ack {
        block_hash: Digest32,
        round: u64,
    },
    Status {
        node_id: String,
        current_round: u64,
        finalized_blocks: usize,
        anchored_afir_roots: usize,
        anchored_mmr_roots: usize,
    },
    Rejected {
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_signed_p2p_frame_binds_timestamp_secs() {
        let sk = SigningKey::generate(&mut OsRng);
        let mut frame = sign_frame("peer-1", &sk, b"payload-teste".to_vec(), 1_700_000_000);
        assert!(verify_frame(&frame).is_ok());

        frame.timestamp_secs += 1;
        assert!(matches!(
            verify_frame(&frame),
            Err(P2pError::InvalidSignature)
        ));
    }
}
