//! Protocolo de handshake binário P2P v2 (`P2pHandshakeV2`) e controle de conexões por IP.
//!
//! Impõe quadro binário de tamanho fixo (128 bytes <= 256 bytes) autenticado por Ed25519
//! sob timeout de 2 segundos antes de qualquer alocação de frame JSON de até 4 MiB.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Prefixo mágico de 4 bytes que identifica o protocolo P2P v2.
pub const HANDSHAKE_V2_MAGIC: [u8; 4] = *b"AKH2";

/// Versão canônica do handshake binário P2P v2.
pub const HANDSHAKE_V2_VERSION: u8 = 2;

/// Tamanho exato do quadro binário de handshake P2P v2 na rede (128 bytes).
/// Layout big-endian:
/// - `magic` (4B) + `version` (1B) + `flags` (1B) + `reserved` (2B)
/// - `sender_pubkey` (32B)
/// - `timestamp_secs` (8B)
/// - `nonce` (16B)
/// - `signature` (64B)
pub const HANDSHAKE_V2_FRAME_LEN: usize = 128;

/// Limite máximo absoluto de bytes pré-autenticação (256 bytes).
pub const MAX_HANDSHAKE_BYTES: usize = 256;

/// Tempo limite padrão para conclusão do handshake binário v2 (2 segundos).
pub const HANDSHAKE_V2_TIMEOUT: Duration = Duration::from_secs(2);

/// Limite padrão de conexões TCP concorrentes por endereço IP.
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 8;

/// Limite global padrão de conexões TCP concorrentes aceitas pelo listener.
pub const DEFAULT_MAX_TOTAL_CONNECTIONS: usize = 128;

/// Número máximo de endereços IP rastreados simultaneamente para falhas de assinatura.
pub const MAX_TRACKED_FAILURE_IPS: usize = 16_384;

/// Limiar padrão de falhas de assinatura/replay por IP antes de iniciar quarentena temporária.
pub const DEFAULT_FAILURE_THRESHOLD: u64 = 5;

/// Duração base padrão da quarentena temporária de um IP (em segundos).
pub const DEFAULT_BASE_BAN_SECS: u64 = 30;

/// Duração máxima padrão da quarentena temporária com backoff exponencial (em segundos).
pub const DEFAULT_MAX_BAN_SECS: u64 = 3_600;

/// Janela temporal padrão para contabilização de falhas reincidentes por IP (em segundos).
pub const DEFAULT_FAILURE_WINDOW_SECS: u64 = 300;

/// Número máximo padrão de pares `(sender_pubkey, nonce)` mantidos no cache anti-replay de handshakes.
pub const DEFAULT_MAX_HANDSHAKE_NONCES: usize = 16_384;

const HANDSHAKE_V2_DOMAIN: &[u8] = b"ARKHE-P2P-HANDSHAKE-V2:";
const HEADER_AND_BODY_LEN: usize = 64; // 4 + 1 + 1 + 2 + 32 + 8 + 16

const _: () = assert!(HANDSHAKE_V2_FRAME_LEN <= MAX_HANDSHAKE_BYTES);
const _: () = assert!(HEADER_AND_BODY_LEN + 64 == HANDSHAKE_V2_FRAME_LEN);

/// Erros tipados do handshake binário P2P v2 e do controle de conexões por IP.
#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("erro de I/O durante o handshake binário P2P v2: {0}")]
    Io(#[from] std::io::Error),
    #[error("tempo limite excedido no handshake binário P2P v2 após {0:?}")]
    Timeout(Duration),
    #[error("cabeçalho mágico inválido no handshake P2P v2 (protocolo legado rejeitado)")]
    InvalidMagic,
    #[error("versão de handshake P2P não suportada: {0}")]
    UnsupportedVersion(u8),
    #[error("flags ou bytes reservados inválidos no handshake P2P v2")]
    InvalidFlags,
    #[error("nonce nulo rejeitado no handshake P2P v2")]
    ZeroNonce,
    #[error("chave pública Ed25519 inválida no handshake P2P v2")]
    InvalidPublicKey,
    #[error("assinatura Ed25519 inválida no handshake P2P v2")]
    InvalidSignature,
    #[error("nonce reutilizado detectado (replay) no handshake P2P v2")]
    ReplayedNonce,
    #[error("timestamp do handshake P2P v2 fora da janela temporal permitida")]
    TimestampOutOfWindow,
    #[error("remetente não autorizado na ACL fail-closed durante o handshake P2P v2")]
    Unauthorized,
    #[error("limite de taxa excedido durante o handshake P2P v2")]
    RateLimited,
    #[error("limite de conexões concorrentes por IP atingido para {0}")]
    IpLimitExceeded(IpAddr),
    #[error("endereço IP {0} em quarentena temporária por falhas repetidas de handshake")]
    IpBanned(IpAddr),
}

/// Quadro binário de tamanho fixo (128 bytes) exigido na abertura de toda conexão P2P v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P2pHandshakeV2 {
    pub version: u8,
    pub sender_pubkey: [u8; 32],
    pub timestamp_secs: u64,
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

impl P2pHandshakeV2 {
    fn encode_unsigned_body(
        version: u8,
        sender_pubkey: &[u8; 32],
        timestamp_secs: u64,
        nonce: &[u8; 16],
    ) -> [u8; HEADER_AND_BODY_LEN] {
        let mut body = [0u8; HEADER_AND_BODY_LEN];
        body[0..4].copy_from_slice(&HANDSHAKE_V2_MAGIC);
        body[4] = version;
        body[5] = 0; // flags
        body[6..8].copy_from_slice(&[0u8; 2]); // reserved
        body[8..40].copy_from_slice(sender_pubkey);
        body[40..48].copy_from_slice(&timestamp_secs.to_be_bytes());
        body[48..64].copy_from_slice(nonce);
        body
    }

    fn signing_payload(body: &[u8; HEADER_AND_BODY_LEN]) -> [u8; 23 + HEADER_AND_BODY_LEN] {
        let mut msg = [0u8; 23 + HEADER_AND_BODY_LEN];
        msg[0..23].copy_from_slice(HANDSHAKE_V2_DOMAIN);
        msg[23..].copy_from_slice(body);
        msg
    }

    /// Constrói e assina um quadro [`P2pHandshakeV2`] com Ed25519 usando `nonce` explícito.
    pub fn new_signed(signing_key: &SigningKey, timestamp_secs: u64, nonce: [u8; 16]) -> Self {
        let sender_pubkey = signing_key.verifying_key().to_bytes();
        let body = Self::encode_unsigned_body(
            HANDSHAKE_V2_VERSION,
            &sender_pubkey,
            timestamp_secs,
            &nonce,
        );
        let msg = Self::signing_payload(&body);
        let sig = signing_key.sign(&msg);
        Self {
            version: HANDSHAKE_V2_VERSION,
            sender_pubkey,
            timestamp_secs,
            nonce,
            signature: sig.to_bytes(),
        }
    }

    /// Constrói e assina um quadro [`P2pHandshakeV2`] gerando um nonce criptográfico não nulo.
    pub fn new_signed_random(signing_key: &SigningKey, timestamp_secs: u64) -> Self {
        let mut nonce = [0u8; 16];
        loop {
            OsRng.fill_bytes(&mut nonce);
            if nonce != [0u8; 16] {
                break;
            }
        }
        Self::new_signed(signing_key, timestamp_secs, nonce)
    }

    /// Serializa o quadro em um arranjo fixo de 128 bytes na pilha (sem alocação de heap).
    pub fn to_bytes(&self) -> [u8; HANDSHAKE_V2_FRAME_LEN] {
        let mut buf = [0u8; HANDSHAKE_V2_FRAME_LEN];
        let body = Self::encode_unsigned_body(
            self.version,
            &self.sender_pubkey,
            self.timestamp_secs,
            &self.nonce,
        );
        buf[0..HEADER_AND_BODY_LEN].copy_from_slice(&body);
        buf[HEADER_AND_BODY_LEN..HANDSHAKE_V2_FRAME_LEN].copy_from_slice(&self.signature);
        buf
    }

    /// Desserializa e valida a estrutura binária fixa de 128 bytes sem usar JSON nem heap.
    pub fn from_bytes(buf: &[u8; HANDSHAKE_V2_FRAME_LEN]) -> Result<Self, HandshakeError> {
        if buf[0..4] != HANDSHAKE_V2_MAGIC {
            return Err(HandshakeError::InvalidMagic);
        }
        let version = buf[4];
        if version != HANDSHAKE_V2_VERSION {
            return Err(HandshakeError::UnsupportedVersion(version));
        }
        if buf[5] != 0 || buf[6] != 0 || buf[7] != 0 {
            return Err(HandshakeError::InvalidFlags);
        }
        let mut sender_pubkey = [0u8; 32];
        sender_pubkey.copy_from_slice(&buf[8..40]);
        let mut ts_bytes = [0u8; 8];
        ts_bytes.copy_from_slice(&buf[40..48]);
        let timestamp_secs = u64::from_be_bytes(ts_bytes);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&buf[48..64]);
        if nonce == [0u8; 16] {
            return Err(HandshakeError::ZeroNonce);
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[64..128]);
        Ok(Self {
            version,
            sender_pubkey,
            timestamp_secs,
            nonce,
            signature,
        })
    }

    /// Verifica se `timestamp_secs` está dentro da janela temporal aceita.
    pub fn verify_timestamp(
        &self,
        now_secs: u64,
        max_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Result<(), HandshakeError> {
        if now_secs.saturating_sub(self.timestamp_secs) > max_age_secs {
            return Err(HandshakeError::TimestampOutOfWindow);
        }
        if self.timestamp_secs > now_secs.saturating_add(max_future_skew_secs) {
            return Err(HandshakeError::TimestampOutOfWindow);
        }
        Ok(())
    }

    /// Verifica a assinatura Ed25519 vinculando versão, chave pública, timestamp e nonce.
    pub fn verify_signature(&self) -> Result<(), HandshakeError> {
        if self.nonce == [0u8; 16] {
            return Err(HandshakeError::ZeroNonce);
        }
        let verifying_key = VerifyingKey::from_bytes(&self.sender_pubkey)
            .map_err(|_| HandshakeError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.signature);
        let body = Self::encode_unsigned_body(
            self.version,
            &self.sender_pubkey,
            self.timestamp_secs,
            &self.nonce,
        );
        let msg = Self::signing_payload(&body);
        verifying_key
            .verify(&msg, &signature)
            .map_err(|_| HandshakeError::InvalidSignature)
    }
}

/// Contrato de validação fail-closed para admissão de conexões P2P v2 na borda.
pub trait P2pHandshakeValidator: Send + Sync {
    /// Valida o quadro [`P2pHandshakeV2`] antes de alocar frames de 4 MiB.
    ///
    /// # Pré-condição de ordenação
    ///
    /// Implementações devem executar as etapas nesta ordem estrita para impedir
    /// lockout de validadores autorizados por pacotes forjados não autenticados:
    /// 1. Verificação da janela temporal (`verify_timestamp`, O(1) sem alocação);
    /// 2. Verificação de ACL fail-closed para `sender_pubkey` (O(1));
    /// 3. Verificação da assinatura Ed25519 (`verify_signature`) antes de debitar
    ///    qualquer estado associado à chave pública;
    /// 4. Verificação anti-replay de `(sender_pubkey, nonce)` no [`HandshakeNonceCache`]
    ///    antes de consumir o balde de taxa da chave pública;
    /// 5. Aplicação do limite de taxa (`rate_limiter`), contabilizando apenas
    ///    tráfego autenticado e inédito do próprio peer.
    fn validate_handshake(
        &self,
        handshake: &P2pHandshakeV2,
        now_secs: u64,
    ) -> Result<[u8; 32], HandshakeError>;

    /// Valida o quadro [`P2pHandshakeV2`] aplicando controle de taxa pré-autenticação por `source_ip`
    /// e registrando falhas de assinatura por IP antes de debitar qualquer cota por `sender_pubkey`.
    fn validate_handshake_from_ip(
        &self,
        handshake: &P2pHandshakeV2,
        source_ip: IpAddr,
        now_secs: u64,
    ) -> Result<[u8; 32], HandshakeError> {
        let _ = source_ip;
        self.validate_handshake(handshake, now_secs)
    }
}

/// Escreve um quadro binário [`P2pHandshakeV2`] (128 bytes) no stream assíncrono sem alocação de heap.
pub async fn write_handshake_v2<W: AsyncWrite + Unpin>(
    writer: &mut W,
    handshake: &P2pHandshakeV2,
) -> Result<(), HandshakeError> {
    let encoded = handshake.to_bytes();
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// Lê um quadro binário [`P2pHandshakeV2`] de 128 bytes na pilha.
///
/// Valida imediatamente os primeiros 4 bytes (`HANDSHAKE_V2_MAGIC`) antes de ler o restante,
/// rejeitando frames legados ou payloads inválidos sem alocar buffers de 4 MiB nem invocar JSON.
pub async fn read_handshake_v2<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<P2pHandshakeV2, HandshakeError> {
    let mut buf = [0u8; HANDSHAKE_V2_FRAME_LEN];
    reader.read_exact(&mut buf[0..4]).await?;
    if buf[0..4] != HANDSHAKE_V2_MAGIC {
        return Err(HandshakeError::InvalidMagic);
    }
    reader
        .read_exact(&mut buf[4..HANDSHAKE_V2_FRAME_LEN])
        .await?;
    P2pHandshakeV2::from_bytes(&buf)
}

#[derive(Default)]
struct HandshakeNonceCacheState {
    seen: HashMap<([u8; 32], [u8; 16]), u64>,
    by_expiry: BTreeMap<(u64, u64), ([u8; 32], [u8; 16])>,
    next_seq: u64,
}

/// Cache anti-replay limitado em memória para pares `(sender_pubkey, nonce)` do [`P2pHandshakeV2`].
///
/// Impõe expiração baseada na janela temporal de aceitação e política fail-closed quando a
/// capacidade máxima é atingida por entradas ainda ativas.
#[derive(Clone)]
pub struct HandshakeNonceCache {
    max_entries: usize,
    state: Arc<Mutex<HandshakeNonceCacheState>>,
}

impl Default for HandshakeNonceCache {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_HANDSHAKE_NONCES)
    }
}

impl HandshakeNonceCache {
    /// Cria um cache anti-replay de handshakes com limite mínimo de 1 entrada.
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            state: Arc::new(Mutex::new(HandshakeNonceCacheState::default())),
        }
    }

    /// Retorna a capacidade máxima configurada para o cache anti-replay.
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Retorna o número atual de pares `(sender_pubkey, nonce)` armazenados no cache.
    pub fn len(&self) -> usize {
        self.state.lock().map(|s| s.seen.len()).unwrap_or(0)
    }

    /// Indica se o cache anti-replay está vazio.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Verifica se `(sender_pubkey, nonce)` já foi observado dentro da janela ativa e registra a entrada.
    ///
    /// - Poda deterministicamente apenas entradas expiradas em relação a `now_secs`.
    /// - Rejeita com [`HandshakeError::ReplayedNonce`] caso o par já esteja ativo.
    /// - Falha fechado com [`HandshakeError::RateLimited`] caso a capacidade máxima seja atingida
    ///   por entradas ainda não expiradas.
    pub fn check_and_record(
        &self,
        sender_pubkey: [u8; 32],
        nonce: [u8; 16],
        timestamp_secs: u64,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<(), HandshakeError> {
        let Ok(mut state) = self.state.lock() else {
            return Err(HandshakeError::RateLimited);
        };

        while let Some((&(expires_at, _seq), _)) = state.by_expiry.first_key_value() {
            if expires_at < now_secs {
                if let Some((_order_key, key)) = state.by_expiry.pop_first() {
                    if state.seen.get(&key).copied() == Some(expires_at) {
                        state.seen.remove(&key);
                    }
                }
            } else {
                break;
            }
        }

        let key = (sender_pubkey, nonce);
        if state.seen.contains_key(&key) {
            return Err(HandshakeError::ReplayedNonce);
        }

        if state.seen.len() >= self.max_entries {
            return Err(HandshakeError::RateLimited);
        }

        let expires_at = timestamp_secs.saturating_add(ttl_secs);
        let seq = state.next_seq;
        state.next_seq = state.next_seq.wrapping_add(1);
        state.seen.insert(key, expires_at);
        state.by_expiry.insert((expires_at, seq), key);
        Ok(())
    }
}

/// Política determinística de quarentena temporária e backoff exponencial por endereço IP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPenaltyPolicy {
    /// Número de falhas de assinatura Ed25519 ou replay de nonce dentro de `window_secs`
    /// necessário para acionar a quarentena do endereço IP.
    pub failure_threshold: u64,
    /// Duração inicial da quarentena (em segundos) ao atingir `failure_threshold`.
    pub base_ban_secs: u64,
    /// Teto máximo da quarentena (em segundos) sob backoff exponencial.
    pub max_ban_secs: u64,
    /// Janela temporal (em segundos) em que falhas consecutivas acumulam penalidade.
    pub window_secs: u64,
    /// Capacidade máxima de endereços IP rastreados simultaneamente (limitada a `MAX_TRACKED_FAILURE_IPS`).
    pub max_tracked_ips: usize,
}

impl Default for IpPenaltyPolicy {
    fn default() -> Self {
        Self {
            failure_threshold: DEFAULT_FAILURE_THRESHOLD,
            base_ban_secs: DEFAULT_BASE_BAN_SECS,
            max_ban_secs: DEFAULT_MAX_BAN_SECS,
            window_secs: DEFAULT_FAILURE_WINDOW_SECS,
            max_tracked_ips: MAX_TRACKED_FAILURE_IPS,
        }
    }
}

impl IpPenaltyPolicy {
    /// Normaliza os parâmetros garantindo limites mínimos seguros e teto absoluto de memória.
    pub fn normalized(self) -> Self {
        let base_ban_secs = self.base_ban_secs.max(1);
        Self {
            failure_threshold: self.failure_threshold.max(1),
            base_ban_secs,
            max_ban_secs: self.max_ban_secs.max(base_ban_secs),
            window_secs: self.window_secs.max(1),
            max_tracked_ips: self.max_tracked_ips.clamp(1, MAX_TRACKED_FAILURE_IPS),
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Copy, Debug)]
struct IpPenaltyEntry {
    failure_count: u64,
    banned_until_secs: u64,
    last_failure_secs: u64,
    expires_at_secs: u64,
    expiry_seq: u64,
}

#[derive(Default)]
struct IpLimiterState {
    per_ip: HashMap<IpAddr, usize>,
    total: usize,
    penalties: HashMap<IpAddr, IpPenaltyEntry>,
    penalty_by_expiry: BTreeMap<(u64, u64), IpAddr>,
    next_penalty_seq: u64,
}

/// Controlador de conexões TCP concorrentes por endereço IP, teto global e quarentena temporária.
#[derive(Clone)]
pub struct IpConnectionLimiter {
    max_per_ip: usize,
    max_total: usize,
    policy: IpPenaltyPolicy,
    state: Arc<Mutex<IpLimiterState>>,
}

impl Default for IpConnectionLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_CONNECTIONS_PER_IP,
            DEFAULT_MAX_TOTAL_CONNECTIONS,
        )
    }
}

impl IpConnectionLimiter {
    /// Cria um limitador de conexões por IP com tetos mínimos de 1 conexão e política padrão de quarentena.
    pub fn new(max_per_ip: usize, max_total: usize) -> Self {
        Self::with_penalty_policy(max_per_ip, max_total, IpPenaltyPolicy::default())
    }

    /// Cria um limitador de conexões por IP com política explícita de quarentena e backoff exponencial.
    pub fn with_penalty_policy(
        max_per_ip: usize,
        max_total: usize,
        policy: IpPenaltyPolicy,
    ) -> Self {
        Self {
            max_per_ip: max_per_ip.max(1),
            max_total: max_total.max(1),
            policy: policy.normalized(),
            state: Arc::new(Mutex::new(IpLimiterState::default())),
        }
    }

    /// Retorna o limite máximo de conexões concorrentes configurado por endereço IP.
    pub fn max_per_ip(&self) -> usize {
        self.max_per_ip
    }

    /// Retorna o limite global de conexões concorrentes configurado no listener.
    pub fn max_total(&self) -> usize {
        self.max_total
    }

    /// Retorna a política normalizada de quarentena por IP.
    pub fn penalty_policy(&self) -> IpPenaltyPolicy {
        self.policy
    }

    /// Tenta reservar um slot de conexão para `ip` no instante atual, falhando fechado caso o limite
    /// ou a quarentena esteja ativa.
    pub fn try_acquire(&self, ip: IpAddr) -> Option<IpConnectionGuard> {
        self.try_acquire_at(ip, current_unix_secs())
    }

    fn prune_expired_penalties(state: &mut IpLimiterState, now_secs: u64) {
        while let Some((&(expires_at, seq), _)) = state.penalty_by_expiry.first_key_value() {
            if expires_at <= now_secs {
                if let Some((_order_key, ip)) = state.penalty_by_expiry.pop_first() {
                    if let Some(entry) = state.penalties.get(&ip) {
                        if entry.expires_at_secs == expires_at && entry.expiry_seq == seq {
                            state.penalties.remove(&ip);
                        }
                    }
                }
            } else {
                break;
            }
        }
    }

    fn ban_duration_secs(&self, failure_count: u64) -> u64 {
        if failure_count < self.policy.failure_threshold {
            return 0;
        }
        let excess = failure_count.saturating_sub(self.policy.failure_threshold);
        let shift = excess.min(63) as u32;
        let multiplier = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        self.policy
            .base_ban_secs
            .saturating_mul(multiplier)
            .min(self.policy.max_ban_secs)
    }

    /// Tenta reservar um slot de conexão para `ip` no instante `now_secs`, falhando fechado caso
    /// o IP esteja em quarentena ou os limites de concorrência sejam atingidos.
    pub fn try_acquire_at(&self, ip: IpAddr, now_secs: u64) -> Option<IpConnectionGuard> {
        let mut state = self.state.lock().ok()?;
        Self::prune_expired_penalties(&mut state, now_secs);
        if state
            .penalties
            .get(&ip)
            .is_some_and(|entry| entry.banned_until_secs > now_secs)
        {
            return None;
        }
        let current_ip = state.per_ip.get(&ip).copied().unwrap_or(0);
        if current_ip >= self.max_per_ip || state.total >= self.max_total {
            return None;
        }
        state.per_ip.insert(ip, current_ip + 1);
        state.total += 1;
        Some(IpConnectionGuard {
            ip,
            state: Arc::clone(&self.state),
        })
    }

    /// Retorna o número de conexões concorrentes ativas para `ip`.
    pub fn active_for_ip(&self, ip: IpAddr) -> usize {
        self.state
            .lock()
            .map(|s| s.per_ip.get(&ip).copied().unwrap_or(0))
            .unwrap_or(0)
    }

    /// Retorna o total de conexões concorrentes ativas no listener.
    pub fn active_total(&self) -> usize {
        self.state.lock().map(|s| s.total).unwrap_or(0)
    }

    /// Registra uma falha de verificação de assinatura Ed25519 ou replay de nonce para `ip`
    /// no instante atual, retornando o total acumulado de falhas para esse endereço.
    pub fn record_signature_failure(&self, ip: IpAddr) -> u64 {
        self.record_signature_failure_at(ip, current_unix_secs())
    }

    /// Registra uma falha de verificação de assinatura Ed25519 ou replay de nonce para `ip`
    /// no instante `now_secs`, retornando o total acumulado de falhas na janela ativa.
    pub fn record_signature_failure_at(&self, ip: IpAddr, now_secs: u64) -> u64 {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        Self::prune_expired_penalties(&mut state, now_secs);

        if let Some(existing) = state.penalties.get(&ip).copied() {
            state
                .penalty_by_expiry
                .remove(&(existing.expires_at_secs, existing.expiry_seq));
            let failure_count = existing.failure_count.saturating_add(1);
            let ban_secs = self.ban_duration_secs(failure_count);
            let banned_until_secs = if ban_secs > 0 {
                existing
                    .banned_until_secs
                    .max(now_secs.saturating_add(ban_secs))
            } else {
                existing.banned_until_secs
            };
            let last_failure_secs = existing.last_failure_secs.max(now_secs);
            let expires_at_secs =
                banned_until_secs.max(last_failure_secs.saturating_add(self.policy.window_secs));
            let expiry_seq = state.next_penalty_seq;
            state.next_penalty_seq = state.next_penalty_seq.wrapping_add(1);
            state.penalties.insert(
                ip,
                IpPenaltyEntry {
                    failure_count,
                    banned_until_secs,
                    last_failure_secs,
                    expires_at_secs,
                    expiry_seq,
                },
            );
            state
                .penalty_by_expiry
                .insert((expires_at_secs, expiry_seq), ip);
            return failure_count;
        }

        while state.penalties.len() >= self.policy.max_tracked_ips {
            let Some((_order_key, oldest_ip)) = state.penalty_by_expiry.pop_first() else {
                break;
            };
            state.penalties.remove(&oldest_ip);
        }

        let failure_count = 1u64;
        let ban_secs = self.ban_duration_secs(failure_count);
        let banned_until_secs = if ban_secs > 0 {
            now_secs.saturating_add(ban_secs)
        } else {
            0
        };
        let expires_at_secs =
            banned_until_secs.max(now_secs.saturating_add(self.policy.window_secs));
        let expiry_seq = state.next_penalty_seq;
        state.next_penalty_seq = state.next_penalty_seq.wrapping_add(1);
        state.penalties.insert(
            ip,
            IpPenaltyEntry {
                failure_count,
                banned_until_secs,
                last_failure_secs: now_secs,
                expires_at_secs,
                expiry_seq,
            },
        );
        state
            .penalty_by_expiry
            .insert((expires_at_secs, expiry_seq), ip);
        failure_count
    }

    /// Indica se `ip` está em quarentena ativa no instante `now_secs`.
    /// Falha fechado (`true`) em caso de lock envenenado.
    pub fn is_banned_at(&self, ip: IpAddr, now_secs: u64) -> bool {
        let Ok(state) = self.state.lock() else {
            return true;
        };
        state
            .penalties
            .get(&ip)
            .is_some_and(|entry| entry.banned_until_secs > now_secs)
    }

    /// Retorna o total acumulado de falhas de assinatura registradas para `ip`.
    pub fn signature_failures_for_ip(&self, ip: IpAddr) -> u64 {
        self.state
            .lock()
            .map(|s| s.penalties.get(&ip).map(|e| e.failure_count).unwrap_or(0))
            .unwrap_or(0)
    }
}

/// Guarda RAII que libera automaticamente o slot de conexão por IP ao encerrar o socket.
pub struct IpConnectionGuard {
    ip: IpAddr,
    state: Arc<Mutex<IpLimiterState>>,
}

impl Drop for IpConnectionGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.total = state.total.saturating_sub(1);
            if let Some(count) = state.per_ip.get_mut(&self.ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.per_ip.remove(&self.ip);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_handshake_v2_roundtrip_and_tamper_detection() {
        let sk = SigningKey::generate(&mut OsRng);
        let now = 1_770_000_000;
        let hs = P2pHandshakeV2::new_signed(&sk, now, [0x42; 16]);
        let bytes = hs.to_bytes();
        assert_eq!(bytes.len(), HANDSHAKE_V2_FRAME_LEN);
        assert!(bytes.len() <= MAX_HANDSHAKE_BYTES);

        let decoded = P2pHandshakeV2::from_bytes(&bytes).expect("quadro válido");
        assert_eq!(decoded, hs);
        decoded.verify_signature().expect("assinatura válida");
        decoded
            .verify_timestamp(now + 5, 300, 30)
            .expect("janela válida");

        let mut tampered = bytes;
        tampered[47] ^= 0x01; // altera timestamp_secs
        let decoded_tampered = P2pHandshakeV2::from_bytes(&tampered).expect("formato válido");
        assert!(matches!(
            decoded_tampered.verify_signature(),
            Err(HandshakeError::InvalidSignature)
        ));

        let mut bad_magic = bytes;
        bad_magic[0] = 0x00;
        assert!(matches!(
            P2pHandshakeV2::from_bytes(&bad_magic),
            Err(HandshakeError::InvalidMagic)
        ));
    }

    #[test]
    fn test_ip_connection_limiter_enforces_per_ip_and_releases_on_drop() {
        let limiter = IpConnectionLimiter::new(2, 4);
        let ip_a = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        let g1 = limiter.try_acquire(ip_a).expect("slot 1");
        let g2 = limiter.try_acquire(ip_a).expect("slot 2");
        assert!(
            limiter.try_acquire(ip_a).is_none(),
            "3ª conexão do mesmo IP deve ser bloqueada"
        );
        assert_eq!(limiter.active_for_ip(ip_a), 2);
        assert_eq!(limiter.active_total(), 2);

        let g_b = limiter.try_acquire(ip_b).expect("outro IP permitido");
        assert_eq!(limiter.active_total(), 3);

        drop(g1);
        assert_eq!(limiter.active_for_ip(ip_a), 1);
        let g3 = limiter.try_acquire(ip_a).expect("slot liberado");
        assert_eq!(limiter.active_for_ip(ip_a), 2);

        drop(g2);
        drop(g3);
        drop(g_b);
        assert_eq!(limiter.active_for_ip(ip_a), 0);
        assert_eq!(limiter.active_total(), 0);
    }

    #[test]
    fn test_ip_connection_limiter_records_signature_failures_per_ip() {
        let limiter = IpConnectionLimiter::new(2, 4);
        let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        assert_eq!(limiter.signature_failures_for_ip(ip_a), 0);
        assert_eq!(limiter.record_signature_failure(ip_a), 1);
        assert_eq!(limiter.record_signature_failure(ip_a), 2);
        assert_eq!(limiter.signature_failures_for_ip(ip_a), 2);
        assert_eq!(limiter.signature_failures_for_ip(ip_b), 0);
    }

    #[test]
    fn test_ip_connection_limiter_quarantine_exponential_backoff_and_ttl_recovery() {
        let policy = IpPenaltyPolicy {
            failure_threshold: 3,
            base_ban_secs: 10,
            max_ban_secs: 35,
            window_secs: 120,
            max_tracked_ips: 64,
        };
        let limiter = IpConnectionLimiter::with_penalty_policy(4, 16, policy);
        let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        let honest = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let t0 = 1_770_000_000;

        // Falhas abaixo do limiar não acionam quarentena.
        assert_eq!(limiter.record_signature_failure_at(attacker, t0), 1);
        assert_eq!(limiter.record_signature_failure_at(attacker, t0 + 1), 2);
        assert!(!limiter.is_banned_at(attacker, t0 + 1));
        assert!(limiter.try_acquire_at(attacker, t0 + 1).is_some());

        // 3ª falha atinge o limiar: quarentena base_ban_secs = 10s (até t0 + 12).
        assert_eq!(limiter.record_signature_failure_at(attacker, t0 + 2), 3);
        assert!(limiter.is_banned_at(attacker, t0 + 2));
        assert!(limiter.is_banned_at(attacker, t0 + 11));
        assert!(
            limiter.try_acquire_at(attacker, t0 + 11).is_none(),
            "IP em quarentena deve ser recusado em try_acquire_at"
        );
        // Outro IP honesto não é afetado.
        assert!(!limiter.is_banned_at(honest, t0 + 11));
        assert!(limiter.try_acquire_at(honest, t0 + 11).is_some());

        // Ao expirar o TTL (t0 + 12), o IP recupera a capacidade de conectar.
        assert!(!limiter.is_banned_at(attacker, t0 + 12));
        assert!(limiter.try_acquire_at(attacker, t0 + 12).is_some());

        // 4ª falha dentro da janela: backoff exponencial 10 * 2^1 = 20s (até t0 + 35).
        assert_eq!(limiter.record_signature_failure_at(attacker, t0 + 15), 4);
        assert!(limiter.is_banned_at(attacker, t0 + 34));
        assert!(!limiter.is_banned_at(attacker, t0 + 35));

        // 5ª falha dentro da janela: 10 * 2^2 = 40s, limitado a max_ban_secs = 35s (até t0 + 75).
        assert_eq!(limiter.record_signature_failure_at(attacker, t0 + 40), 5);
        assert!(limiter.is_banned_at(attacker, t0 + 74));
        assert!(!limiter.is_banned_at(attacker, t0 + 75));

        // Após expiração da janela completa (t0 + 40 + 120 = t0 + 160), a entrada é podada.
        assert!(limiter.try_acquire_at(attacker, t0 + 160).is_some());
        assert_eq!(limiter.signature_failures_for_ip(attacker), 0);
    }

    #[test]
    fn test_ip_connection_limiter_bounded_eviction_and_overflow_safe_backoff() {
        let policy = IpPenaltyPolicy {
            failure_threshold: 1,
            base_ban_secs: 10,
            max_ban_secs: 60,
            window_secs: 300,
            max_tracked_ips: 2,
        };
        let limiter = IpConnectionLimiter::with_penalty_policy(2, 8, policy);
        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
        let t0 = 1_770_000_000;

        limiter.record_signature_failure_at(ip1, t0);
        limiter.record_signature_failure_at(ip2, t0 + 5);
        // Capacidade = 2: inserir ip3 evicta deterministicamente a entrada mais antiga (ip1).
        limiter.record_signature_failure_at(ip3, t0 + 10);

        assert_eq!(limiter.signature_failures_for_ip(ip1), 0);
        assert!(!limiter.is_banned_at(ip1, t0 + 10));
        assert!(limiter.is_banned_at(ip2, t0 + 10));
        assert!(limiter.is_banned_at(ip3, t0 + 10));

        // Reincidência extrema (> 64 falhas) não pode causar overflow no deslocamento exponencial.
        for step in 0..80u64 {
            limiter.record_signature_failure_at(ip3, t0 + 10 + step);
        }
        assert!(limiter.is_banned_at(ip3, t0 + 10 + 79 + 59));
        assert!(!limiter.is_banned_at(ip3, t0 + 10 + 79 + 60));
    }

    #[test]
    fn test_handshake_nonce_cache_rejects_replay_and_prunes_after_expiry() {
        let cache = HandshakeNonceCache::new(8);
        let pubkey_a = [0x11; 32];
        let pubkey_b = [0x22; 32];
        let nonce = [0xAB; 16];
        let ts = 1_770_000_000;
        let ttl = 330; // max_age_secs (300) + max_future_skew_secs (30)

        assert!(cache.is_empty());
        cache
            .check_and_record(pubkey_a, nonce, ts, ts, ttl)
            .expect("primeira observação deve ser aceita");
        assert_eq!(cache.len(), 1);

        // Mesmo (pubkey_a, nonce) dentro da janela (incluindo o último segundo da janela) é replay.
        let err = cache
            .check_and_record(pubkey_a, nonce, ts, ts + ttl, ttl)
            .expect_err("replay dentro do TTL deve ser rejeitado");
        assert!(matches!(err, HandshakeError::ReplayedNonce));

        // Mesmo nonce de outra chave pública não colide.
        cache
            .check_and_record(pubkey_b, nonce, ts, ts + 10, ttl)
            .expect("outro remetente com mesmo nonce não deve colidir");
        assert_eq!(cache.len(), 2);

        // Após `timestamp_secs + ttl_secs`, as entradas expiradas são podadas deterministicamente.
        cache
            .check_and_record(pubkey_a, nonce, ts + ttl + 1, ts + ttl + 1, ttl)
            .expect("após expiração do TTL, entrada expirada é podada e nova entrada é aceita");
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_handshake_nonce_cache_fails_closed_at_capacity_until_expiry() {
        let cache = HandshakeNonceCache::new(2);
        let pubkey = [0x33; 32];
        let ts = 1_770_000_000;
        let ttl = 60;

        cache
            .check_and_record(pubkey, [0x01; 16], ts, ts, ttl)
            .expect("entrada 1");
        cache
            .check_and_record(pubkey, [0x02; 16], ts + 10, ts + 10, ttl)
            .expect("entrada 2");

        // Cache cheio com entradas ainda ativas: falha fechado sem evictar entradas válidas.
        let err = cache
            .check_and_record(pubkey, [0x03; 16], ts + 20, ts + 20, ttl)
            .expect_err("cache saturado com entradas ativas deve falhar fechado");
        assert!(matches!(err, HandshakeError::RateLimited));
        assert_eq!(cache.len(), 2);

        // A entrada 1 continua protegida contra replay (não foi evictada).
        let replay_err = cache
            .check_and_record(pubkey, [0x01; 16], ts, ts + 20, ttl)
            .expect_err("entrada ativa não pode ter sido evictada");
        assert!(matches!(replay_err, HandshakeError::ReplayedNonce));

        // Quando a entrada 1 expira (now > ts + ttl), apenas ela é podada e a entrada 3 passa.
        cache
            .check_and_record(pubkey, [0x03; 16], ts + ttl + 1, ts + ttl + 1, ttl)
            .expect("poda de entrada expirada libera vaga para nova entrada");
        assert_eq!(cache.len(), 2);
    }
}
