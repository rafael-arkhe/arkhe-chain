use crate::handshake::{write_handshake_v2, HandshakeError, P2pHandshakeV2, HANDSHAKE_V2_TIMEOUT};
use arkhe_afir::AfirReceipt;
use arkhe_core::{CanonicalError, Digest32};
use arkhe_crypto::{CryptoError, DistributedHybridSignature, MlDsa65KeyPair, MlDsa65PublicKey};
use arkhe_hyperspace_sdk::DagBlock;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Snapshot of the AFiR replay guard state exchanged on DAG broadcasts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AfirReplaySnapshot {
    pub tracked_entries: usize,
}

/// Maximum serialized P2P frame size (4 MiB) to prevent unbounded allocation DoS.
pub const MAX_P2P_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Teto máximo de tamanho de frame antes da autenticação inicial da conexão (256 KiB),
/// evitando alocação de 4 MiB por sockets anônimos antes da validação de ACL e taxa.
pub const MAX_UNAUTHENTICATED_FRAME_BYTES: usize = 256 * 1024;

const FRAME_DOMAIN_SEPARATOR: &[u8] = b"ARKHE-P2P-FRAME-V1:";
const MMR_ANCHOR_DOMAIN: &[u8] = b"ARKHE:MMR_ANCHOR_COMMITMENT:v1:";

/// Tempos limite de transporte P2P para conexão, handshake v2, escrita, leitura e ociosidade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P2pTimeouts {
    pub connect: Duration,
    pub handshake: Duration,
    pub write: Duration,
    pub read: Duration,
    pub idle: Duration,
}

impl Default for P2pTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(3),
            handshake: HANDSHAKE_V2_TIMEOUT,
            write: Duration::from_secs(3),
            read: Duration::from_secs(5),
            idle: Duration::from_secs(30),
        }
    }
}

impl P2pTimeouts {
    /// Orçamento total para entrega em cauda destacada após atingimento do quórum.
    pub fn tail_budget(&self) -> Duration {
        self.connect
            .saturating_add(self.handshake)
            .saturating_add(self.write)
            .saturating_add(self.read)
    }
}

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("Erro de I/O na camada P2P: {0}")]
    Io(#[from] std::io::Error),
    #[error("Erro de serialização na camada P2P: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Erro de desserialização JSON estrita na camada P2P: {0}")]
    StrictJson(#[from] CanonicalError),
    #[error("Falha no handshake binário P2P v2: {0}")]
    Handshake(#[from] HandshakeError),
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
    #[error("Limite de taxa excedido para o remetente: {0}")]
    RateLimited(String),
    #[error("Requisição rejeitada pelo nó remoto: {0}")]
    RemoteRejected(String),
    #[error("Tempo limite excedido na operação P2P ({operation}) após {elapsed:?}")]
    Timeout {
        operation: &'static str,
        elapsed: Duration,
    },
}

/// Envelope de transporte autenticado assinado com a chave de identidade Ed25519 do remetente.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    read_frame_with_limit(reader, MAX_P2P_FRAME_BYTES).await
}

/// Lê e verifica um frame assinado com limite explícito de tamanho antes da alocação do buffer.
pub async fn read_frame_with_limit<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<SignedP2pFrame, P2pError> {
    read_frame_with_admission(reader, max_frame_bytes, |_| Ok(())).await
}

/// Lê um frame assinado aplicando o teto `max_frame_bytes` antes da alocação de memória e
/// executando `admit_before_verify` (ACL e rate limit) antes da verificação Ed25519 completa.
pub async fn read_frame_with_admission<R, F>(
    reader: &mut R,
    max_frame_bytes: usize,
    admit_before_verify: F,
) -> Result<SignedP2pFrame, P2pError>
where
    R: AsyncRead + Unpin,
    F: FnOnce(&SignedP2pFrame) -> Result<(), P2pError>,
{
    let effective_max = max_frame_bytes.min(MAX_P2P_FRAME_BYTES);
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > effective_max {
        return Err(P2pError::FrameTooLarge {
            size: len,
            max: effective_max,
        });
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let frame: SignedP2pFrame = arkhe_core::from_strict_json_slice(&buf)?;
    admit_before_verify(&frame)?;
    verify_frame(&frame)?;
    Ok(frame)
}

/// Envia um [`SignedP2pFrame`] já assinado sobre um stream aberto com timeouts de escrita e leitura,
/// verificando a assinatura Ed25519 e a chave pública esperada na resposta.
pub async fn send_signed_frame_on_stream<S, Resp>(
    stream: &mut S,
    frame: &SignedP2pFrame,
    expected_peer_pubkey: Option<[u8; 32]>,
    timeouts: P2pTimeouts,
) -> Result<Resp, P2pError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    Resp: DeserializeOwned,
{
    tokio::time::timeout(timeouts.write, write_frame(stream, frame))
        .await
        .map_err(|_| P2pError::Timeout {
            operation: "write",
            elapsed: timeouts.write,
        })??;

    let resp_frame = tokio::time::timeout(timeouts.read, read_frame(stream))
        .await
        .map_err(|_| P2pError::Timeout {
            operation: "read",
            elapsed: timeouts.read,
        })??;

    if let Some(expected_key) = expected_peer_pubkey {
        if resp_frame.sender_pubkey != expected_key {
            return Err(P2pError::PeerIdentityMismatch);
        }
    }
    let resp: Resp = arkhe_core::from_strict_json_slice(&resp_frame.payload)?;
    Ok(resp)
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
    send_authenticated_request_with_timeouts(
        addr,
        expected_peer_pubkey,
        sender_id,
        signing_key,
        request,
        P2pTimeouts::default(),
    )
    .await
}

/// Envia uma requisição autenticada sobre uma conexão TCP dedicada respeitando [`P2pTimeouts`].
pub async fn send_authenticated_request_with_timeouts<Req, Resp>(
    addr: SocketAddr,
    expected_peer_pubkey: Option<[u8; 32]>,
    sender_id: &str,
    signing_key: &SigningKey,
    request: &Req,
    timeouts: P2pTimeouts,
) -> Result<Resp, P2pError>
where
    Req: Serialize,
    Resp: DeserializeOwned,
{
    let mut stream = tokio::time::timeout(timeouts.connect, TcpStream::connect(addr))
        .await
        .map_err(|_| P2pError::Timeout {
            operation: "connect",
            elapsed: timeouts.connect,
        })??;
    let _ = stream.set_nodelay(true);
    let handshake = P2pHandshakeV2::new_signed_random(signing_key, now_unix_secs());
    tokio::time::timeout(
        timeouts.handshake,
        write_handshake_v2(&mut stream, &handshake),
    )
    .await
    .map_err(|_| P2pError::Timeout {
        operation: "handshake",
        elapsed: timeouts.handshake,
    })??;
    let payload = serde_json::to_vec(request)?;
    let frame = sign_frame(sender_id, signing_key, payload, now_unix_secs());
    send_signed_frame_on_stream(&mut stream, &frame, expected_peer_pubkey, timeouts).await
}

/// Chave de indexação do pool de conexões persistentes por identidade Ed25519 e endereço TCP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PeerPoolKey {
    pub pubkey: [u8; 32],
    pub addr: SocketAddr,
}

struct PooledStream {
    stream: TcpStream,
    last_used: Instant,
}

type PeerPoolEntry = Arc<tokio::sync::Mutex<Option<PooledStream>>>;

fn is_retryable_stale_socket_error(err: &P2pError) -> bool {
    matches!(
        err,
        P2pError::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
            )
    )
}

/// Pool persistente de conexões TCP por peer com conexão sob demanda, handshake binário v2,
/// TTL de ociosidade e descarte seguro em falhas ou timeouts.
#[derive(Clone)]
pub struct PeerConnectionPool {
    timeouts: P2pTimeouts,
    signing_key: Arc<SigningKey>,
    entries: Arc<std::sync::Mutex<HashMap<PeerPoolKey, PeerPoolEntry>>>,
}

impl PeerConnectionPool {
    /// Cria um novo pool com os tempos limite e a chave Ed25519 obrigatória para handshake P2P v2.
    pub fn new(timeouts: P2pTimeouts, signing_key: Arc<SigningKey>) -> Self {
        Self {
            timeouts,
            signing_key,
            entries: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    /// Retorna os tempos limite ativos do pool.
    pub fn timeouts(&self) -> P2pTimeouts {
        self.timeouts
    }

    fn entry_for(&self, key: PeerPoolKey) -> PeerPoolEntry {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
            .clone()
    }

    async fn connect(&self, addr: SocketAddr) -> Result<PooledStream, P2pError> {
        let mut stream = tokio::time::timeout(self.timeouts.connect, TcpStream::connect(addr))
            .await
            .map_err(|_| P2pError::Timeout {
                operation: "connect",
                elapsed: self.timeouts.connect,
            })??;
        let _ = stream.set_nodelay(true);
        let handshake = P2pHandshakeV2::new_signed_random(&self.signing_key, now_unix_secs());
        tokio::time::timeout(
            self.timeouts.handshake,
            write_handshake_v2(&mut stream, &handshake),
        )
        .await
        .map_err(|_| P2pError::Timeout {
            operation: "handshake",
            elapsed: self.timeouts.handshake,
        })??;
        Ok(PooledStream {
            stream,
            last_used: Instant::now(),
        })
    }

    /// Envia um [`SignedP2pFrame`] reutilizando a conexão persistente do peer quando disponível.
    ///
    /// Restringe a reconexão automática exclusivamente a falhas de pré-escrita ou EOF/reset imediato
    /// em sockets reutilizados obsoletos. Nunca repete automaticamente após `P2pError::Timeout` em
    /// leitura para evitar falsos replays.
    pub async fn send_signed_frame<Resp>(
        &self,
        key: PeerPoolKey,
        frame: &SignedP2pFrame,
    ) -> Result<Resp, P2pError>
    where
        Resp: DeserializeOwned,
    {
        let entry = self.entry_for(key);
        let mut guard = entry.lock().await;

        // Retira o stream do slot antes de qualquer `.await` para garantir segurança contra
        // cancelamento: se a tarefa for abortada em meio a I/O, o socket é fechado e o slot fica vazio.
        let mut maybe_pooled = guard.take();
        if let Some(ref pooled) = maybe_pooled {
            if pooled.last_used.elapsed() >= self.timeouts.idle {
                maybe_pooled = None;
            }
        }

        let (mut pooled, reused) = match maybe_pooled {
            Some(existing) => (existing, true),
            None => (self.connect(key.addr).await?, false),
        };

        match send_signed_frame_on_stream(
            &mut pooled.stream,
            frame,
            Some(key.pubkey),
            self.timeouts,
        )
        .await
        {
            Ok(resp) => {
                pooled.last_used = Instant::now();
                *guard = Some(pooled);
                Ok(resp)
            }
            Err(err) if reused && is_retryable_stale_socket_error(&err) => {
                drop(pooled);
                let mut fresh = self.connect(key.addr).await?;
                let resp = send_signed_frame_on_stream(
                    &mut fresh.stream,
                    frame,
                    Some(key.pubkey),
                    self.timeouts,
                )
                .await?;
                fresh.last_used = Instant::now();
                *guard = Some(fresh);
                Ok(resp)
            }
            Err(err) => {
                drop(pooled);
                Err(err)
            }
        }
    }

    /// Remove e fecha imediatamente qualquer conexão em cache para o peer informado.
    pub async fn evict(&self, key: &PeerPoolKey) {
        let entry = {
            let entries = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            entries.get(key).cloned()
        };
        if let Some(entry) = entry {
            let mut guard = entry.lock().await;
            *guard = None;
        }
    }

    /// Descarta conexões ociosas que já ultrapassaram `P2pTimeouts::idle`.
    pub async fn evict_idle(&self) {
        let entries: Vec<PeerPoolEntry> = {
            let map = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.values().cloned().collect()
        };
        for entry in entries {
            let mut guard = entry.lock().await;
            if let Some(ref pooled) = *guard {
                if pooled.last_used.elapsed() >= self.timeouts.idle {
                    *guard = None;
                }
            }
        }
    }

    /// Indica se existe uma conexão TCP aberta em cache para o peer especificado.
    pub async fn has_cached_stream(&self, key: &PeerPoolKey) -> bool {
        let entry = {
            let entries = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            entries.get(key).cloned()
        };
        match entry {
            Some(entry) => entry.lock().await.is_some(),
            None => false,
        }
    }
}

/// Compromisso de raiz MMR móvel L3 ancorado no DAG Mysticeti com assinatura híbrida verificável.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub enum AnchorPayload {
    AfirReceipt(Box<AfirReceipt>),
    MmrRoot(MmrAnchorCommitment),
}

/// Wire messages handled by [`crate::consensus::MysticetiConsensusEngine`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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

    #[tokio::test]
    async fn test_read_frame_with_admission_checks_size_and_acl_before_ed25519() {
        // 1. Frame acima do limite pré-auth é rejeitado antes de tentar ler o corpo.
        let oversized_header = ((MAX_UNAUTHENTICATED_FRAME_BYTES as u32) + 1).to_be_bytes();
        let mut cursor = std::io::Cursor::new(oversized_header.to_vec());
        let err = read_frame_with_limit(&mut cursor, MAX_UNAUTHENTICATED_FRAME_BYTES)
            .await
            .expect_err("frame acima do limite deve falhar antes da alocação");
        assert!(matches!(
            err,
            P2pError::FrameTooLarge { size, max }
                if size == MAX_UNAUTHENTICATED_FRAME_BYTES + 1
                    && max == MAX_UNAUTHENTICATED_FRAME_BYTES
        ));

        // 2. Frame com assinatura Ed25519 inválida deve retornar UnauthorizedSender (e não InvalidSignature)
        // comprovando que a admissão (ACL/rate limit) executa antes da verificação Ed25519.
        let sk = SigningKey::generate(&mut OsRng);
        let mut bad_sig_frame = sign_frame("rogue-peer", &sk, b"payload".to_vec(), 1_700_000_000);
        bad_sig_frame.signature = vec![0u8; 64];
        let encoded = serde_json::to_vec(&bad_sig_frame).unwrap();
        let mut wire = Vec::with_capacity(4 + encoded.len());
        wire.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        wire.extend_from_slice(&encoded);

        let mut reader = std::io::Cursor::new(wire);
        let acl_err =
            read_frame_with_admission(&mut reader, MAX_UNAUTHENTICATED_FRAME_BYTES, |candidate| {
                Err(P2pError::UnauthorizedSender(candidate.sender_id.clone()))
            })
            .await
            .expect_err("ACL deve rejeitar antes de verify_frame");
        assert!(
            matches!(acl_err, P2pError::UnauthorizedSender(ref id) if id == "rogue-peer"),
            "esperado UnauthorizedSender antes de InvalidSignature, obtido {acl_err:?}"
        );
    }

    #[tokio::test]
    async fn test_read_frame_rejects_duplicate_json_keys() {
        let sk = SigningKey::generate(&mut OsRng);
        let pubkey_json = serde_json::to_string(&sk.verifying_key().to_bytes()).unwrap();
        let dup_json = format!(
            r#"{{"sender_id":"peer-a","sender_id":"peer-b","sender_pubkey":{pubkey_json},"timestamp_secs":1700000000,"payload":[],"signature":[]}}"#
        );
        let encoded = dup_json.as_bytes();
        let mut wire = Vec::with_capacity(4 + encoded.len());
        wire.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        wire.extend_from_slice(encoded);

        let mut cursor = std::io::Cursor::new(wire);
        let err = read_frame(&mut cursor)
            .await
            .expect_err("read_frame deve rejeitar chaves JSON duplicadas");
        assert!(
            matches!(
                err,
                P2pError::StrictJson(CanonicalError::DuplicateJsonKey(ref key))
                    if key == "sender_id"
            ),
            "esperado P2pError::StrictJson(DuplicateJsonKey(\"sender_id\")), obtido {err:?}"
        );
    }
}
