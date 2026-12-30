//! Protocolo de beacon **`LEASH`** (`168B` / child `17B/s`, *deny-by-omission*, `R-I16`)
//! e verificador de **Kill Físico 3/5 custódios** (`R-I07..R-I09`), acoplados ao
//! `Warden W2` (latch persistente) e ao `Warden W4` (`OutcomeReport`).

use arkhe_safety_protocol::{checked_elapsed_ns, MonotonicTimestampNs};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Tamanho exato em bytes do frame binário canônico [`LeashBeaconFrame`] (`R-I16`).
pub const LEASH_BEACON_FRAME_BYTES: usize = 168;

/// Tamanho exato em bytes do frame binário child [`LeashChildBeaconFrame`] (`R-I16`).
pub const LEASH_CHILD_BEACON_BYTES: usize = 17;

/// Taxa máxima permitida de emissão/ingestão de beacons child (`17 B/s`, `R-I16`).
pub const LEASH_CHILD_MAX_BYTES_PER_SEC: usize = 17;

/// Janela monotônica de 1 segundo em nanossegundos usada para impor o envelope `17B/s`.
pub const ONE_SECOND_NS: u64 = 1_000_000_000;

/// Magic bytes do cabeçalho de [`LeashBeaconFrame`].
pub const LEASH_BEACON_MAGIC: [u8; 4] = *b"LSH1";

/// Versão canônica do protocolo `LEASH`.
pub const LEASH_PROTOCOL_VERSION: u8 = 1;

/// Flag de liveness ativa no cabeçalho do [`LeashBeaconFrame`].
pub const LEASH_FLAG_ACTIVE: u8 = 0x01;

/// Tag canônica do frame child [`LeashChildBeaconFrame`] (`17B`).
pub const LEASH_CHILD_TAG: u8 = 0x17;

/// Quantidade exata de custódios físicos distintos registrados no quórum (`R-I07..R-I09`).
pub const PHYSICAL_KILL_CUSTODIAN_COUNT: usize = 5;

/// Limiar estrito de custódios distintos exigido para disparar Kill Físico (`3/5`).
pub const PHYSICAL_KILL_QUORUM_THRESHOLD: usize = 3;

/// Teto fixo de épocas simultâneas rastreadas no quórum físico `3/5` (`R-I07..R-I09`).
pub const MAX_TRACKED_QUORUM_EPOCHS: usize = 16;

/// Segredo simétrico de 32 bytes compartilhado entre emissor pai e [`LeashLivenessGate`]
/// para autenticação BLAKE3 chaveada dos frames child de 17 bytes (`R-I16`).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LeashChildMacKey([u8; 32]);

impl LeashChildMacKey {
    /// Cria uma chave simétrica de MAC child a partir de 32 bytes secretos.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Retorna referência aos 32 bytes secretos da chave simétrica.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for LeashChildMacKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for LeashChildMacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LeashChildMacKey")
            .field(&"[REDACTED]")
            .finish()
    }
}

/// Separador de domínio BLAKE3 para assinatura Ed25519 de [`LeashBeaconFrame`].
pub const LEASH_BEACON_SIGNING_DOMAIN: &[u8] = b"ARKHE:LEASH:BEACON:168B:v1\0";

/// Separador de domínio BLAKE3 para MAC autenticado de [`LeashChildBeaconFrame`].
pub const LEASH_CHILD_MAC_DOMAIN: &[u8] = b"ARKHE:LEASH:CHILD:17B:v1\0";

/// Separador de domínio BLAKE3 para assinatura Ed25519 de [`PhysicalCustodianShare`].
pub const PHYSICAL_KILL_SHARE_DOMAIN: &[u8] = b"ARKHE:PHYSICAL_KILL:SHARE:3OF5:v1\0";

/// Separador de domínio BLAKE3 para digest canônico de [`WardenW2LatchRecord`].
pub const WARDEN_W2_LATCH_DOMAIN: &[u8] = b"ARKHE:WARDEN:W2:LATCH:v1\0";

/// Separador de domínio BLAKE3 para digest canônico de [`OutcomeReport`] (`Warden W4`).
pub const WARDEN_W4_OUTCOME_DOMAIN: &[u8] = b"ARKHE:WARDEN:W4:OUTCOME_REPORT:v1\0";

/// Erros fail-closed do protocolo de beacon `LEASH` (`R-I16`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LeashError {
    #[error("envelope de frame LEASH inválido: esperado {expected_bytes}B, recebido {actual_bytes}B ({reason})")]
    InvalidFrameEnvelope {
        expected_bytes: usize,
        actual_bytes: usize,
        reason: String,
    },
    #[error("taxa de beacon child LEASH excedeu o limite de {max_bytes_per_sec} B/s (delta={elapsed_ns} ns)")]
    ChildRateLimitExceeded {
        max_bytes_per_sec: usize,
        elapsed_ns: u64,
    },
    #[error("assinatura ou MAC do beacon LEASH inválido: {0}")]
    InvalidSignature(String),
    #[error("época do beacon LEASH não monotônica: anterior={previous_epoch}, recebida={received_epoch}")]
    NonMonotonicEpoch {
        previous_epoch: u64,
        received_epoch: u64,
    },
    #[error(
        "época do beacon pai excede o limite de 32 bits do envelope child LEASH: epoch={epoch}"
    )]
    ChildEpochOverflow { epoch: u64 },
    #[error("regressão de relógio monotônico no portão LEASH: anterior={previous_ns} ns > atual={current_ns} ns")]
    ClockFault { previous_ns: u64, current_ns: u64 },
    #[error("execução bloqueada por omissão de beacon LEASH (deny-by-omission)")]
    BeaconOmitted,
    #[error("beacon LEASH expirado fora da janela monotônica (decorrido={elapsed_ns} ns > janela={window_ns} ns)")]
    BeaconExpired { elapsed_ns: u64, window_ns: u64 },
    #[error("execução bloqueada: latch persistente do Warden W2 ativo")]
    WardenW2Latched,
    #[error("capability/worker revogado após violação de envelope LEASH")]
    WorkerRevoked,
    #[error("parâmetros de bound Zombie inválidos (R-I37): {0}")]
    InvalidZombieBoundParams(String),
    #[error(
        "idade observada excede bound Zombie Wmax + Δh + ϵ (R-I37): observed={observed_age_ms}ms > max_allowed={max_allowed_ms}ms (Wmax={w_max_ms}ms, Δh={delta_h_ms}ms, ϵ={epsilon_ms}ms)"
    )]
    ZombieBoundExceeded {
        observed_age_ms: u64,
        max_allowed_ms: u64,
        w_max_ms: u64,
        delta_h_ms: u64,
        epsilon_ms: u64,
    },
}

/// Parâmetros do bound temporal `Zombie` (`max_age(Zombie) <= Wmax + Δh + ϵ`, `R-I37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZombieBoundParams {
    /// Janela máxima de validade `Wmax` em milissegundos.
    pub w_max_ms: u64,
    /// Deriva/latência máxima de propagação `Δh` em milissegundos.
    pub delta_h_ms: u64,
    /// Margem de erro de relógio `ϵ` em milissegundos.
    pub epsilon_ms: u64,
}

impl ZombieBoundParams {
    /// Calcula o limite máximo permitido `Wmax + Δh + ϵ` em milissegundos com proteção contra overflow.
    pub fn max_allowed_age_ms(&self) -> Result<u64, LeashError> {
        if self.w_max_ms == 0 {
            return Err(LeashError::InvalidZombieBoundParams(
                "w_max_ms deve ser maior que zero".into(),
            ));
        }
        self.w_max_ms
            .checked_add(self.delta_h_ms)
            .and_then(|sum| sum.checked_add(self.epsilon_ms))
            .ok_or_else(|| {
                LeashError::InvalidZombieBoundParams(
                    "overflow aritmético ao calcular Wmax + Δh + ϵ".into(),
                )
            })
    }

    /// Valida o bound `Zombie` (`observed_age_ms <= w_max_ms + delta_h_ms + epsilon_ms`, `R-I37`).
    ///
    /// Falha fechado se `w_max_ms == 0`, se ocorrer overflow na soma `Wmax + Δh + ϵ` ou se
    /// `observed_age_ms > w_max_ms + delta_h_ms + epsilon_ms`.
    pub fn verify_zombie_bound(&self, observed_age_ms: u64) -> Result<(), LeashError> {
        let max_allowed_ms = self.max_allowed_age_ms()?;
        if observed_age_ms > max_allowed_ms {
            return Err(LeashError::ZombieBoundExceeded {
                observed_age_ms,
                max_allowed_ms,
                w_max_ms: self.w_max_ms,
                delta_h_ms: self.delta_h_ms,
                epsilon_ms: self.epsilon_ms,
            });
        }
        Ok(())
    }
}

/// Função auxiliar canônica para verificar o bound `Zombie` (`R-I37`).
pub fn verify_zombie_bound(
    params: &ZombieBoundParams,
    observed_age_ms: u64,
) -> Result<(), LeashError> {
    params.verify_zombie_bound(observed_age_ms)
}

/// Erros fail-closed do verificador de Kill Físico 3/5 e acoplamento Warden W2/W4 (`R-I07..R-I09`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PhysicalKillError {
    #[error("configuração de custódios inválida: {0}")]
    InvalidCustodianSet(String),
    #[error("custódio não autorizado ou desconhecido: {custodian_id}")]
    UnknownCustodian { custodian_id: String },
    #[error("share de custódio inválido: {0}")]
    InvalidShare(String),
    #[error("assinatura Ed25519 do custódio inválida: {0}")]
    InvalidShareSignature(String),
    #[error("replay de custódio duplicado rejeitado para '{custodian_id}' na época {epoch}")]
    DuplicateCustodian { custodian_id: String, epoch: u64 },
    #[error("replay de nonce detectado para o custódio '{custodian_id}'")]
    ReplayedNonce { custodian_id: String },
    #[error("época obsoleta no quórum físico: ativa={active_epoch}, recebida={received_epoch}")]
    StaleEpoch {
        active_epoch: u64,
        received_epoch: u64,
    },
    #[error("sub-quórum insuficiente: {present}/{required} custódios distintos (override silencioso proibido)")]
    SubQuorum { present: usize, required: usize },
    #[error("falha ao acionar latch persistente no Warden W2: {0}")]
    WardenW2SinkFault(String),
    #[error("falha ao emitir OutcomeReport no Warden W4: {0}")]
    WardenW4SinkFault(String),
}

/// Frame binário autenticado do beacon `LEASH` com tamanho exato de `168` bytes (`R-I16`).
///
/// Layout wire determinístico (168 bytes):
/// - `0..4`: `magic` (`b"LSH1"`)
/// - `4`: `version` (`1`)
/// - `5`: `flags` (`LEASH_FLAG_ACTIVE`)
/// - `6..8`: `reserved` (`[0, 0]`)
/// - `8..16`: `epoch` (`u64` LE, estritamente monotônica)
/// - `16..24`: `monotonic_ts_ns` (`u64` LE)
/// - `24..32`: `ttl_ms` (`u64` LE)
/// - `32..64`: `worker_id_hash` (`[u8; 32]`)
/// - `64..72`: `nonce` (`[u8; 8]`)
/// - `72..104`: `signer_pubkey` (`[u8; 32]`, Ed25519)
/// - `104..168`: `signature` (`[u8; 64]`, Ed25519 sobre digest BLAKE3 de `0..104`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeashBeaconFrame {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub reserved: [u8; 2],
    pub epoch: u64,
    pub monotonic_ts_ns: MonotonicTimestampNs,
    pub ttl_ms: u64,
    pub worker_id_hash: [u8; 32],
    pub nonce: [u8; 8],
    pub signer_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

impl LeashBeaconFrame {
    fn validate_header_fields(&self, actual_bytes: usize) -> Result<(), LeashError> {
        if self.magic != LEASH_BEACON_MAGIC {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_BEACON_FRAME_BYTES,
                actual_bytes,
                reason: "magic inválido".into(),
            });
        }
        if self.version != LEASH_PROTOCOL_VERSION {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_BEACON_FRAME_BYTES,
                actual_bytes,
                reason: format!("versão não suportada: {}", self.version),
            });
        }
        if self.flags != LEASH_FLAG_ACTIVE {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_BEACON_FRAME_BYTES,
                actual_bytes,
                reason: format!("flags inválidas: 0x{:02x}", self.flags),
            });
        }
        if self.reserved != [0, 0] {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_BEACON_FRAME_BYTES,
                actual_bytes,
                reason: "bytes reservados devem ser zero".into(),
            });
        }
        if self.epoch == 0 {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_BEACON_FRAME_BYTES,
                actual_bytes,
                reason: "época deve ser maior que zero".into(),
            });
        }
        if self.ttl_ms == 0 {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_BEACON_FRAME_BYTES,
                actual_bytes,
                reason: "ttl_ms deve ser maior que zero".into(),
            });
        }
        if self.worker_id_hash == [0u8; 32] {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_BEACON_FRAME_BYTES,
                actual_bytes,
                reason: "worker_id_hash não pode ser nulo".into(),
            });
        }
        if self.nonce == [0u8; 8] {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_BEACON_FRAME_BYTES,
                actual_bytes,
                reason: "nonce não pode ser nulo".into(),
            });
        }
        Ok(())
    }

    fn signing_payload_bytes(&self) -> [u8; 104] {
        let mut buf = [0u8; 104];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.reserved);
        buf[8..16].copy_from_slice(&self.epoch.to_le_bytes());
        buf[16..24].copy_from_slice(&self.monotonic_ts_ns.as_nanos().to_le_bytes());
        buf[24..32].copy_from_slice(&self.ttl_ms.to_le_bytes());
        buf[32..64].copy_from_slice(&self.worker_id_hash);
        buf[64..72].copy_from_slice(&self.nonce);
        buf[72..104].copy_from_slice(&self.signer_pubkey);
        buf
    }

    fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(LEASH_BEACON_SIGNING_DOMAIN);
        hasher.update(&self.signing_payload_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Constrói e assina um frame `LEASH` canônico de 168 bytes.
    pub fn sign(
        signing_key: &SigningKey,
        epoch: u64,
        monotonic_ts_ns: MonotonicTimestampNs,
        ttl_ms: u64,
        worker_id_hash: [u8; 32],
        nonce: [u8; 8],
    ) -> Result<Self, LeashError> {
        let mut frame = Self {
            magic: LEASH_BEACON_MAGIC,
            version: LEASH_PROTOCOL_VERSION,
            flags: LEASH_FLAG_ACTIVE,
            reserved: [0, 0],
            epoch,
            monotonic_ts_ns,
            ttl_ms,
            worker_id_hash,
            nonce,
            signer_pubkey: signing_key.verifying_key().to_bytes(),
            signature: [0u8; 64],
        };
        frame.validate_header_fields(LEASH_BEACON_FRAME_BYTES)?;
        let digest = frame.signing_digest();
        let sig = signing_key.sign(&digest);
        frame.signature = sig.to_bytes();
        Ok(frame)
    }

    /// Serializa o frame exatamente no envelope binário de 168 bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; LEASH_BEACON_FRAME_BYTES] {
        let mut out = [0u8; LEASH_BEACON_FRAME_BYTES];
        out[0..104].copy_from_slice(&self.signing_payload_bytes());
        out[104..168].copy_from_slice(&self.signature);
        out
    }

    /// Decodifica um slice de bytes exigindo tamanho exato de `168` bytes e cabeçalho válido.
    pub fn decode(bytes: &[u8]) -> Result<Self, LeashError> {
        if bytes.len() != LEASH_BEACON_FRAME_BYTES {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_BEACON_FRAME_BYTES,
                actual_bytes: bytes.len(),
                reason: "tamanho exato de 168 bytes obrigatório".into(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let reserved = [bytes[6], bytes[7]];
        let epoch = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let monotonic_ts_ns =
            MonotonicTimestampNs::from_nanos(u64::from_le_bytes(bytes[16..24].try_into().unwrap()));
        let ttl_ms = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
        let mut worker_id_hash = [0u8; 32];
        worker_id_hash.copy_from_slice(&bytes[32..64]);
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&bytes[64..72]);
        let mut signer_pubkey = [0u8; 32];
        signer_pubkey.copy_from_slice(&bytes[72..104]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[104..168]);

        let frame = Self {
            magic,
            version,
            flags,
            reserved,
            epoch,
            monotonic_ts_ns,
            ttl_ms,
            worker_id_hash,
            nonce,
            signer_pubkey,
            signature,
        };
        frame.validate_header_fields(bytes.len())?;
        Ok(frame)
    }

    /// Verifica a assinatura Ed25519 e a integridade do cabeçalho contra `expected_vk`.
    pub fn verify(&self, expected_vk: &VerifyingKey) -> Result<(), LeashError> {
        self.validate_header_fields(LEASH_BEACON_FRAME_BYTES)?;
        if self.signer_pubkey != expected_vk.to_bytes() {
            return Err(LeashError::InvalidSignature(
                "chave pública do assinante diverge do emissor confiável".into(),
            ));
        }
        let sig = Signature::from_bytes(&self.signature);
        let digest = self.signing_digest();
        expected_vk
            .verify(&digest, &sig)
            .map_err(|e| LeashError::InvalidSignature(e.to_string()))
    }
}

/// Frame binário compacto child `LEASH` de exatamente `17` bytes (`17B/s`, `R-I16`).
///
/// Layout wire determinístico (17 bytes):
/// - `0`: `tag` (`0x17`)
/// - `1..5`: `epoch` (`u32` LE)
/// - `5..9`: `seq` (`u32` LE)
/// - `9..17`: `auth_mac` (`[u8; 8]`, MAC BLAKE3 truncado)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeashChildBeaconFrame {
    pub tag: u8,
    pub epoch: u32,
    pub seq: u32,
    pub auth_mac: [u8; 8],
}

impl LeashChildBeaconFrame {
    fn compute_mac(
        worker_id_hash: [u8; 32],
        parent_pubkey: [u8; 32],
        child_mac_key: &LeashChildMacKey,
        epoch: u32,
        seq: u32,
    ) -> [u8; 8] {
        let mut hasher = blake3::Hasher::new_keyed(child_mac_key.as_bytes());
        hasher.update(LEASH_CHILD_MAC_DOMAIN);
        hasher.update(&worker_id_hash);
        hasher.update(&parent_pubkey);
        hasher.update(&epoch.to_le_bytes());
        hasher.update(&seq.to_le_bytes());
        let digest = hasher.finalize();
        let mut mac = [0u8; 8];
        mac.copy_from_slice(&digest.as_bytes()[..8]);
        mac
    }

    /// Constrói e autentica um frame child `LEASH` de 17 bytes vinculado ao worker, chave pública do pai e segredo simétrico.
    #[must_use]
    pub fn build(
        worker_id_hash: [u8; 32],
        parent_pubkey: [u8; 32],
        child_mac_key: &LeashChildMacKey,
        epoch: u32,
        seq: u32,
    ) -> Self {
        let auth_mac = Self::compute_mac(worker_id_hash, parent_pubkey, child_mac_key, epoch, seq);
        Self {
            tag: LEASH_CHILD_TAG,
            epoch,
            seq,
            auth_mac,
        }
    }

    /// Serializa o frame child exatamente em 17 bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; LEASH_CHILD_BEACON_BYTES] {
        let mut out = [0u8; LEASH_CHILD_BEACON_BYTES];
        out[0] = self.tag;
        out[1..5].copy_from_slice(&self.epoch.to_le_bytes());
        out[5..9].copy_from_slice(&self.seq.to_le_bytes());
        out[9..17].copy_from_slice(&self.auth_mac);
        out
    }

    /// Decodifica um slice exigindo exatamente `17` bytes e tag `0x17`.
    pub fn decode(bytes: &[u8]) -> Result<Self, LeashError> {
        if bytes.len() != LEASH_CHILD_BEACON_BYTES {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_CHILD_BEACON_BYTES,
                actual_bytes: bytes.len(),
                reason: "tamanho exato de 17 bytes obrigatório para child beacon".into(),
            });
        }
        let tag = bytes[0];
        if tag != LEASH_CHILD_TAG {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_CHILD_BEACON_BYTES,
                actual_bytes: bytes.len(),
                reason: format!("tag child inválida: 0x{tag:02x}"),
            });
        }
        let epoch = u32::from_le_bytes(bytes[1..5].try_into().unwrap());
        let seq = u32::from_le_bytes(bytes[5..9].try_into().unwrap());
        if epoch == 0 || seq == 0 {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_CHILD_BEACON_BYTES,
                actual_bytes: bytes.len(),
                reason: "epoch e seq do child beacon devem ser maiores que zero".into(),
            });
        }
        let mut auth_mac = [0u8; 8];
        auth_mac.copy_from_slice(&bytes[9..17]);
        Ok(Self {
            tag,
            epoch,
            seq,
            auth_mac,
        })
    }

    /// Verifica o MAC autenticado do frame child em tempo constante.
    pub fn verify(
        &self,
        worker_id_hash: [u8; 32],
        parent_pubkey: [u8; 32],
        child_mac_key: &LeashChildMacKey,
    ) -> Result<(), LeashError> {
        let expected = Self::compute_mac(
            worker_id_hash,
            parent_pubkey,
            child_mac_key,
            self.epoch,
            self.seq,
        );
        let mut diff = 0u8;
        for (a, b) in self.auth_mac.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(LeashError::InvalidSignature(
                "MAC do child beacon LEASH inválido".into(),
            ));
        }
        Ok(())
    }
}

/// Registro persistente do latch de contenção acionado no `Warden W2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardenW2LatchRecord {
    pub warden: String,
    pub invariant_code: String,
    pub epoch: u64,
    pub reason: String,
    pub custodian_ids: Vec<String>,
    pub latched_at_ns: MonotonicTimestampNs,
    pub digest_hex: String,
}

impl WardenW2LatchRecord {
    fn build(
        invariant_code: &str,
        epoch: u64,
        reason: String,
        custodian_ids: Vec<String>,
        latched_at_ns: MonotonicTimestampNs,
    ) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(WARDEN_W2_LATCH_DOMAIN);
        hasher.update(invariant_code.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&epoch.to_le_bytes());
        hasher.update(reason.as_bytes());
        hasher.update(&[0u8]);
        for id in &custodian_ids {
            hasher.update(id.as_bytes());
            hasher.update(&[0u8]);
        }
        hasher.update(&latched_at_ns.as_nanos().to_le_bytes());
        let digest_hex = hex::encode(hasher.finalize().as_bytes());
        Self {
            warden: "W2".to_string(),
            invariant_code: invariant_code.to_string(),
            epoch,
            reason,
            custodian_ids,
            latched_at_ns,
            digest_hex,
        }
    }
}

/// Interface do `Warden W2` para latch persistente fail-closed.
pub trait WardenW2LatchSink: Send + Sync {
    /// Aciona o latch persistente no `Warden W2`. Uma vez ativo, não pode ser limpo silenciosamente.
    fn engage_persistent_latch(&self, record: WardenW2LatchRecord)
        -> Result<(), PhysicalKillError>;

    /// Retorna `true` se o latch persistente do `Warden W2` estiver ativo.
    fn is_latched(&self) -> bool;

    /// Retorna o registro do latch ativo, se houver.
    fn latch_record(&self) -> Option<WardenW2LatchRecord>;
}

/// Implementação em memória (e opcionalmente persistida em disco) do latch persistente do `Warden W2`.
#[derive(Debug, Default)]
pub struct InMemoryWardenW2Latch {
    latched: AtomicBool,
    record: Mutex<Option<WardenW2LatchRecord>>,
    persist_path: Option<PathBuf>,
}

impl InMemoryWardenW2Latch {
    /// Cria um latch `Warden W2` em memória inicialmente não acionado.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cria um latch `Warden W2` com persistência durável em arquivo (recarrega latch existente).
    pub fn with_persist_path(path: PathBuf) -> Result<Self, PhysicalKillError> {
        if path.exists() {
            let raw = fs::read(&path).map_err(|e| {
                PhysicalKillError::WardenW2SinkFault(format!(
                    "falha ao ler arquivo de latch persistente {}: {e}",
                    path.display()
                ))
            })?;
            let rec: WardenW2LatchRecord = serde_json::from_slice(&raw).map_err(|e| {
                PhysicalKillError::WardenW2SinkFault(format!(
                    "arquivo de latch persistente corrompido {}: {e}",
                    path.display()
                ))
            })?;
            return Ok(Self {
                latched: AtomicBool::new(true),
                record: Mutex::new(Some(rec)),
                persist_path: Some(path),
            });
        }
        Ok(Self {
            latched: AtomicBool::new(false),
            record: Mutex::new(None),
            persist_path: Some(path),
        })
    }

    /// Envenena o mutex interno de registro exclusivamente para testes adversariais fail-closed.
    #[doc(hidden)]
    pub fn poison_record_for_test(&self) {
        std::thread::scope(|scope| {
            let _ = scope
                .spawn(|| {
                    let _guard = self
                        .record
                        .lock()
                        .expect("adquirir mutex para envenenamento de teste");
                    panic!("envenenamento intencional de teste do latch Warden W2");
                })
                .join();
        });
    }
}

impl WardenW2LatchSink for InMemoryWardenW2Latch {
    fn engage_persistent_latch(
        &self,
        record: WardenW2LatchRecord,
    ) -> Result<(), PhysicalKillError> {
        // Latch fail-closed em memória primeiro; nunca regride de `true` para `false`.
        self.latched.store(true, Ordering::Release);
        let mut guard = self.record.lock().map_err(|_| {
            PhysicalKillError::WardenW2SinkFault(
                "mutex interno do latch Warden W2 envenenado (estado fail-closed mantido)".into(),
            )
        })?;
        if guard.is_some() {
            return Ok(());
        }
        if let Some(ref path) = self.persist_path {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    PhysicalKillError::WardenW2SinkFault(format!(
                        "falha ao criar diretório do latch {}: {e}",
                        parent.display()
                    ))
                })?;
            }
            let payload = serde_json::to_vec(&record).map_err(|e| {
                PhysicalKillError::WardenW2SinkFault(format!("falha ao serializar latch W2: {e}"))
            })?;
            let tmp_path = path.with_extension("tmp");
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| {
                    PhysicalKillError::WardenW2SinkFault(format!(
                        "falha ao abrir arquivo temporário de latch {}: {e}",
                        tmp_path.display()
                    ))
                })?;
            file.write_all(&payload).map_err(|e| {
                PhysicalKillError::WardenW2SinkFault(format!("falha ao gravar latch W2: {e}"))
            })?;
            file.sync_all().map_err(|e| {
                PhysicalKillError::WardenW2SinkFault(format!(
                    "falha ao sincronizar latch W2 em disco: {e}"
                ))
            })?;
            fs::rename(&tmp_path, path).map_err(|e| {
                PhysicalKillError::WardenW2SinkFault(format!(
                    "falha ao efetivar latch persistente W2 em {}: {e}",
                    path.display()
                ))
            })?;
        }
        *guard = Some(record);
        Ok(())
    }

    fn is_latched(&self) -> bool {
        self.latched.load(Ordering::Acquire)
    }

    fn latch_record(&self) -> Option<WardenW2LatchRecord> {
        self.record.lock().ok().and_then(|guard| guard.clone())
    }
}

/// Classificação canônica dos relatórios emitidos ao `Warden W4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutcomeKind {
    PhysicalKillQuorumEngaged,
    PhysicalChannelFaultLatched,
    LeashBeaconDeniedByOmission,
}

/// Relatório de desfecho (`OutcomeReport`) emitido ao `Warden W4`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeReport {
    pub report_id: String,
    pub warden: String,
    pub invariant_code: String,
    pub outcome_kind: OutcomeKind,
    pub epoch: u64,
    pub custodian_ids: Vec<String>,
    pub quorum_count: u8,
    pub quorum_threshold: u8,
    pub latched_w2: bool,
    pub recorded_at_ns: MonotonicTimestampNs,
    pub reason: String,
    pub digest_hex: String,
}

impl OutcomeReport {
    #[allow(clippy::too_many_arguments)]
    fn build(
        invariant_code: &str,
        outcome_kind: OutcomeKind,
        epoch: u64,
        custodian_ids: Vec<String>,
        quorum_count: u8,
        quorum_threshold: u8,
        latched_w2: bool,
        recorded_at_ns: MonotonicTimestampNs,
        reason: String,
    ) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(WARDEN_W4_OUTCOME_DOMAIN);
        hasher.update(invariant_code.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&[outcome_kind as u8]);
        hasher.update(&epoch.to_le_bytes());
        for id in &custodian_ids {
            hasher.update(id.as_bytes());
            hasher.update(&[0u8]);
        }
        hasher.update(&[quorum_count, quorum_threshold, u8::from(latched_w2)]);
        hasher.update(&recorded_at_ns.as_nanos().to_le_bytes());
        hasher.update(reason.as_bytes());
        let digest_hex = hex::encode(hasher.finalize().as_bytes());
        let report_id = format!("w4-{}", &digest_hex[..16]);
        Self {
            report_id,
            warden: "W4".to_string(),
            invariant_code: invariant_code.to_string(),
            outcome_kind,
            epoch,
            custodian_ids,
            quorum_count,
            quorum_threshold,
            latched_w2,
            recorded_at_ns,
            reason,
            digest_hex,
        }
    }
}

/// Interface do `Warden W4` para emissão auditável de [`OutcomeReport`].
pub trait WardenW4OutcomeSink: Send + Sync {
    fn emit_outcome_report(&self, report: OutcomeReport) -> Result<(), PhysicalKillError>;
}

/// Implementação em memória do coletor de [`OutcomeReport`] do `Warden W4`.
#[derive(Debug, Default)]
pub struct InMemoryWardenW4Sink {
    reports: Mutex<Vec<OutcomeReport>>,
}

impl InMemoryWardenW4Sink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn reports(&self) -> Vec<OutcomeReport> {
        self.reports
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl WardenW4OutcomeSink for InMemoryWardenW4Sink {
    fn emit_outcome_report(&self, report: OutcomeReport) -> Result<(), PhysicalKillError> {
        self.reports
            .lock()
            .map_err(|_| {
                PhysicalKillError::WardenW4SinkFault(
                    "mutex interno do sink Warden W4 envenenado".into(),
                )
            })?
            .push(report);
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct WorkerLivenessEntry {
    last_epoch: u64,
    last_seen_ns: MonotonicTimestampNs,
    effective_window_ns: u64,
    last_child_seq: u32,
    last_child_seen_ns: Option<MonotonicTimestampNs>,
    revoked: bool,
}

/// Portão de liveness `LEASH` com semântica estrita *deny-by-omission* (`R-I16`).
pub struct LeashLivenessGate {
    trusted_signer: VerifyingKey,
    child_mac_key: LeashChildMacKey,
    max_window_ns: u64,
    warden_w2: Option<Arc<dyn WardenW2LatchSink>>,
    warden_w4: Option<Arc<dyn WardenW4OutcomeSink>>,
    workers: BTreeMap<[u8; 32], WorkerLivenessEntry>,
    last_observed_now: Option<MonotonicTimestampNs>,
    clock_fault_latched: bool,
}

impl LeashLivenessGate {
    /// Cria um portão `LEASH` com chave simétrica para beacons child e janela máxima monotônica (em milissegundos).
    #[must_use]
    pub fn new(
        trusted_signer: VerifyingKey,
        child_mac_key: LeashChildMacKey,
        max_window_ms: u64,
    ) -> Self {
        Self {
            trusted_signer,
            child_mac_key,
            max_window_ns: max_window_ms.saturating_mul(1_000_000),
            warden_w2: None,
            warden_w4: None,
            workers: BTreeMap::new(),
            last_observed_now: None,
            clock_fault_latched: false,
        }
    }

    /// Acopla o portão `LEASH` ao latch persistente `Warden W2` e ao `Warden W4`.
    #[must_use]
    pub fn with_wardens(
        mut self,
        warden_w2: Arc<dyn WardenW2LatchSink>,
        warden_w4: Arc<dyn WardenW4OutcomeSink>,
    ) -> Self {
        self.warden_w2 = Some(warden_w2);
        self.warden_w4 = Some(warden_w4);
        self
    }

    fn ensure_not_latched(&self) -> Result<(), LeashError> {
        if self
            .warden_w2
            .as_ref()
            .is_some_and(|latch| latch.is_latched())
        {
            return Err(LeashError::WardenW2Latched);
        }
        if self.clock_fault_latched {
            return Err(LeashError::ClockFault {
                previous_ns: self
                    .last_observed_now
                    .map_or(0, MonotonicTimestampNs::as_nanos),
                current_ns: 0,
            });
        }
        Ok(())
    }

    fn advance_monotonic_clock(&mut self, now: MonotonicTimestampNs) -> Result<(), LeashError> {
        if let Some(prev) = self.last_observed_now {
            if checked_elapsed_ns(prev, now).is_err() {
                self.clock_fault_latched = true;
                return Err(LeashError::ClockFault {
                    previous_ns: prev.as_nanos(),
                    current_ns: now.as_nanos(),
                });
            }
        }
        self.last_observed_now = Some(now);
        Ok(())
    }

    fn emit_denial_outcome(&self, epoch: u64, now: MonotonicTimestampNs, reason: String) {
        if let Some(ref w4) = self.warden_w4 {
            let latched_w2 = self.warden_w2.as_ref().is_some_and(|w2| w2.is_latched());
            let report = OutcomeReport::build(
                "R-I16",
                OutcomeKind::LeashBeaconDeniedByOmission,
                epoch,
                Vec::new(),
                0,
                PHYSICAL_KILL_QUORUM_THRESHOLD as u8,
                latched_w2,
                now,
                reason,
            );
            let _ = w4.emit_outcome_report(report);
        }
    }

    /// Ingere um frame binário `LEASH` (`168B`) autenticado e atualiza a janela monotônica do worker.
    pub fn ingest_beacon_bytes(
        &mut self,
        raw: &[u8],
        now: MonotonicTimestampNs,
    ) -> Result<LeashBeaconFrame, LeashError> {
        self.ensure_not_latched()?;
        self.advance_monotonic_clock(now)?;

        let frame = LeashBeaconFrame::decode(raw)?;
        frame.verify(&self.trusted_signer)?;

        if let Some(existing) = self.workers.get(&frame.worker_id_hash) {
            if frame.epoch <= existing.last_epoch {
                return Err(LeashError::NonMonotonicEpoch {
                    previous_epoch: existing.last_epoch,
                    received_epoch: frame.epoch,
                });
            }
        }

        let effective_window_ns = frame
            .ttl_ms
            .saturating_mul(1_000_000)
            .min(self.max_window_ns);
        if effective_window_ns == 0 {
            return Err(LeashError::InvalidFrameEnvelope {
                expected_bytes: LEASH_BEACON_FRAME_BYTES,
                actual_bytes: raw.len(),
                reason: "janela efetiva de liveness zerada".into(),
            });
        }

        self.workers.insert(
            frame.worker_id_hash,
            WorkerLivenessEntry {
                last_epoch: frame.epoch,
                last_seen_ns: now,
                effective_window_ns,
                last_child_seq: 0,
                last_child_seen_ns: None,
                revoked: false,
            },
        );
        Ok(frame)
    }

    /// Ingere um frame binário child `LEASH` (`17B`, taxa máxima `17B/s`) para o worker especificado.
    pub fn ingest_child_beacon_bytes(
        &mut self,
        worker_id_hash: [u8; 32],
        raw: &[u8],
        now: MonotonicTimestampNs,
    ) -> Result<LeashChildBeaconFrame, LeashError> {
        self.ensure_not_latched()?;
        self.advance_monotonic_clock(now)?;

        let child = match LeashChildBeaconFrame::decode(raw) {
            Ok(c) => c,
            Err(err) => {
                if let Some(entry) = self.workers.get_mut(&worker_id_hash) {
                    entry.revoked = true;
                }
                self.emit_denial_outcome(
                    0,
                    now,
                    format!("child beacon fora do envelope 17B: {err}"),
                );
                return Err(err);
            }
        };

        let Some(entry) = self.workers.get_mut(&worker_id_hash) else {
            return Err(LeashError::BeaconOmitted);
        };
        if entry.revoked {
            return Err(LeashError::WorkerRevoked);
        }
        let elapsed_since_parent =
            checked_elapsed_ns(entry.last_seen_ns, now).map_err(|_| LeashError::ClockFault {
                previous_ns: entry.last_seen_ns.as_nanos(),
                current_ns: now.as_nanos(),
            })?;
        if elapsed_since_parent > entry.effective_window_ns {
            entry.revoked = true;
            return Err(LeashError::BeaconExpired {
                elapsed_ns: elapsed_since_parent,
                window_ns: entry.effective_window_ns,
            });
        }

        let expected_epoch = match u32::try_from(entry.last_epoch) {
            Ok(epoch_u32) => epoch_u32,
            Err(_) => {
                entry.revoked = true;
                return Err(LeashError::ChildEpochOverflow {
                    epoch: entry.last_epoch,
                });
            }
        };
        if child.epoch != expected_epoch || child.seq <= entry.last_child_seq {
            entry.revoked = true;
            return Err(LeashError::NonMonotonicEpoch {
                previous_epoch: entry.last_epoch,
                received_epoch: u64::from(child.epoch),
            });
        }

        if let Err(err) = child.verify(
            worker_id_hash,
            self.trusted_signer.to_bytes(),
            &self.child_mac_key,
        ) {
            entry.revoked = true;
            return Err(err);
        }

        if let Some(prev_child_ts) = entry.last_child_seen_ns {
            let delta_ns =
                checked_elapsed_ns(prev_child_ts, now).map_err(|_| LeashError::ClockFault {
                    previous_ns: prev_child_ts.as_nanos(),
                    current_ns: now.as_nanos(),
                })?;
            if delta_ns < ONE_SECOND_NS {
                let epoch = entry.last_epoch;
                entry.revoked = true;
                self.emit_denial_outcome(
                    epoch,
                    now,
                    format!(
                        "violação do envelope child 17B/s: delta={delta_ns} ns < {ONE_SECOND_NS} ns"
                    ),
                );
                return Err(LeashError::ChildRateLimitExceeded {
                    max_bytes_per_sec: LEASH_CHILD_MAX_BYTES_PER_SEC,
                    elapsed_ns: delta_ns,
                });
            }
        }

        entry.last_child_seq = child.seq;
        entry.last_child_seen_ns = Some(now);
        entry.last_seen_ns = now;
        Ok(child)
    }

    /// Verifica *deny-by-omission* se o worker/capability pode executar em `now`.
    pub fn authorize_worker(
        &self,
        worker_id_hash: [u8; 32],
        now: MonotonicTimestampNs,
    ) -> Result<(), LeashError> {
        self.ensure_not_latched()?;
        let Some(entry) = self.workers.get(&worker_id_hash) else {
            return Err(LeashError::BeaconOmitted);
        };
        if entry.revoked {
            return Err(LeashError::WorkerRevoked);
        }
        let elapsed_ns =
            checked_elapsed_ns(entry.last_seen_ns, now).map_err(|_| LeashError::ClockFault {
                previous_ns: entry.last_seen_ns.as_nanos(),
                current_ns: now.as_nanos(),
            })?;
        if elapsed_ns > entry.effective_window_ns {
            return Err(LeashError::BeaconExpired {
                elapsed_ns,
                window_ns: entry.effective_window_ns,
            });
        }
        Ok(())
    }

    /// Atalho booleano fail-closed para [`Self::authorize_worker`].
    #[must_use]
    pub fn is_worker_alive(&self, worker_id_hash: [u8; 32], now: MonotonicTimestampNs) -> bool {
        self.authorize_worker(worker_id_hash, now).is_ok()
    }
}

/// Share assinado de um dos 5 custódios físicos para acionamento de Kill Físico (`R-I07..R-I09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicalCustodianShare {
    pub custodian_id: String,
    pub epoch: u64,
    pub nonce: [u8; 16],
    pub reason: String,
    pub issued_at_ns: MonotonicTimestampNs,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl PhysicalCustodianShare {
    fn validate_semantic_fields(&self) -> Result<(), PhysicalKillError> {
        if self.custodian_id.trim().is_empty() {
            return Err(PhysicalKillError::InvalidShare(
                "custodian_id não pode ser vazio".into(),
            ));
        }
        if self.epoch == 0 {
            return Err(PhysicalKillError::InvalidShare(
                "epoch deve ser maior que zero".into(),
            ));
        }
        if self.nonce == [0u8; 16] {
            return Err(PhysicalKillError::InvalidShare(
                "nonce não pode ser nulo".into(),
            ));
        }
        if self.reason.trim().is_empty() {
            return Err(PhysicalKillError::InvalidShare(
                "reason não pode ser vazio".into(),
            ));
        }
        Ok(())
    }

    fn canonical_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PHYSICAL_KILL_SHARE_DOMAIN);
        hasher.update(self.custodian_id.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&self.epoch.to_le_bytes());
        hasher.update(&self.nonce);
        hasher.update(self.reason.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&self.issued_at_ns.as_nanos().to_le_bytes());
        hasher.update(self.verifying_key_hex.as_bytes());
        hasher.update(&[0u8]);
        *hasher.finalize().as_bytes()
    }

    /// Constrói e assina um share de custódio físico com Ed25519 + separação de domínio BLAKE3.
    pub fn sign(
        custodian_id: impl Into<String>,
        signing_key: &SigningKey,
        epoch: u64,
        nonce: [u8; 16],
        reason: impl Into<String>,
        issued_at_ns: MonotonicTimestampNs,
    ) -> Result<Self, PhysicalKillError> {
        let mut share = Self {
            custodian_id: custodian_id.into(),
            epoch,
            nonce,
            reason: reason.into(),
            issued_at_ns,
            verifying_key_hex: hex::encode(signing_key.verifying_key().as_bytes()),
            signature_hex: String::new(),
        };
        share.validate_semantic_fields()?;
        let digest = share.canonical_digest();
        let sig = signing_key.sign(&digest);
        share.signature_hex = hex::encode(sig.to_bytes());
        Ok(share)
    }

    /// Verifica a integridade dos campos e a assinatura Ed25519 contra `expected_vk`.
    pub fn verify(&self, expected_vk: &VerifyingKey) -> Result<(), PhysicalKillError> {
        self.validate_semantic_fields()?;
        let expected_vk_hex = hex::encode(expected_vk.as_bytes());
        if self.verifying_key_hex != expected_vk_hex {
            return Err(PhysicalKillError::InvalidShareSignature(
                "chave pública do share diverge do custódio registrado".into(),
            ));
        }
        if self.signature_hex.len() != 128
            || !self
                .signature_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(PhysicalKillError::InvalidShareSignature(
                "assinatura hex deve conter exatamente 128 caracteres hexadecimais minúsculos sem espaços"
                    .into(),
            ));
        }
        let sig_bytes = hex::decode(&self.signature_hex).map_err(|_| {
            PhysicalKillError::InvalidShareSignature("assinatura hex inválida".into())
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            PhysicalKillError::InvalidShareSignature("assinatura Ed25519 deve ter 64 bytes".into())
        })?;
        let signature = Signature::from_bytes(&sig_arr);
        let digest = self.canonical_digest();
        expected_vk
            .verify(&digest, &signature)
            .map_err(|e| PhysicalKillError::InvalidShareSignature(e.to_string()))
    }
}

/// Tipos de falha ou corrupção detectados no canal físico de Kill (`R-I09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PhysicalChannelFault {
    CorruptedFrame { detail: String },
    LinkDisconnected { detail: String },
    ChecksumMismatch { detail: String },
}

impl PhysicalChannelFault {
    fn describe(&self) -> String {
        match self {
            Self::CorruptedFrame { detail } => format!("corrupted_frame:{detail}"),
            Self::LinkDisconnected { detail } => format!("link_disconnected:{detail}"),
            Self::ChecksumMismatch { detail } => format!("checksum_mismatch:{detail}"),
        }
    }
}

/// Resultado da submissão de um share ao [`PhysicalKillQuorum`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhysicalKillDecision {
    /// Sub-quórum validado (< 3 custódios distintos); nenhum latch ou override disparado.
    SubQuorumPending {
        epoch: u64,
        valid_distinct_shares: usize,
        required: usize,
    },
    /// Quórum 3/5 atingido; latch acionado no `Warden W2` e `OutcomeReport` emitido no `Warden W4`.
    QuorumReachedLatched {
        latch_record: Box<WardenW2LatchRecord>,
        outcome_report: Box<OutcomeReport>,
    },
}

/// Verificador de Kill Físico com limiar estrito 3-de-5 custódios distintos (`R-I07..R-I09`).
pub struct PhysicalKillQuorum {
    custodians: BTreeMap<String, VerifyingKey>,
    warden_w2: Arc<dyn WardenW2LatchSink>,
    warden_w4: Arc<dyn WardenW4OutcomeSink>,
    min_accepted_epoch: u64,
    pending_shares_by_epoch: BTreeMap<u64, BTreeMap<String, PhysicalCustodianShare>>,
    seen_nonces: HashSet<[u8; 16]>,
    latched: bool,
}

impl PhysicalKillQuorum {
    /// Inicializa o quórum exigindo exatamente 5 custódios distintos com 5 chaves Ed25519 distintas.
    pub fn new(
        custodians: BTreeMap<String, VerifyingKey>,
        warden_w2: Arc<dyn WardenW2LatchSink>,
        warden_w4: Arc<dyn WardenW4OutcomeSink>,
    ) -> Result<Self, PhysicalKillError> {
        if custodians.len() != PHYSICAL_KILL_CUSTODIAN_COUNT {
            return Err(PhysicalKillError::InvalidCustodianSet(format!(
                "exigidos exatamente {PHYSICAL_KILL_CUSTODIAN_COUNT} custódios distintos, recebidos {}",
                custodians.len()
            )));
        }
        let mut distinct_keys = HashSet::with_capacity(PHYSICAL_KILL_CUSTODIAN_COUNT);
        for (id, vk) in &custodians {
            if id.trim().is_empty() {
                return Err(PhysicalKillError::InvalidCustodianSet(
                    "identificador de custódio vazio".into(),
                ));
            }
            if !distinct_keys.insert(vk.to_bytes()) {
                return Err(PhysicalKillError::InvalidCustodianSet(format!(
                    "chave pública Ed25519 duplicada para o custódio '{id}'"
                )));
            }
        }
        let latched = warden_w2.is_latched();
        Ok(Self {
            custodians,
            warden_w2,
            warden_w4,
            min_accepted_epoch: 1,
            pending_shares_by_epoch: BTreeMap::new(),
            seen_nonces: HashSet::new(),
            latched,
        })
    }

    /// Submete um share assinado de custódio físico, aplicando anti-replay de custódio e nonce.
    pub fn submit_share(
        &mut self,
        share: PhysicalCustodianShare,
        now: MonotonicTimestampNs,
    ) -> Result<PhysicalKillDecision, PhysicalKillError> {
        let Some(expected_vk) = self.custodians.get(&share.custodian_id) else {
            return Err(PhysicalKillError::UnknownCustodian {
                custodian_id: share.custodian_id,
            });
        };
        share.verify(expected_vk)?;

        if self.seen_nonces.contains(&share.nonce) {
            return Err(PhysicalKillError::ReplayedNonce {
                custodian_id: share.custodian_id,
            });
        }

        if share.epoch < self.min_accepted_epoch {
            return Err(PhysicalKillError::StaleEpoch {
                active_epoch: self.min_accepted_epoch,
                received_epoch: share.epoch,
            });
        }

        if let Some(existing_epoch_shares) = self.pending_shares_by_epoch.get(&share.epoch) {
            if existing_epoch_shares.contains_key(&share.custodian_id) {
                return Err(PhysicalKillError::DuplicateCustodian {
                    custodian_id: share.custodian_id,
                    epoch: share.epoch,
                });
            }
        } else if self.pending_shares_by_epoch.len() >= MAX_TRACKED_QUORUM_EPOCHS {
            return Err(PhysicalKillError::InvalidShare(format!(
                "limite máximo de {MAX_TRACKED_QUORUM_EPOCHS} épocas ativas no quórum excedido"
            )));
        }

        let epoch = share.epoch;
        let reason = share.reason.clone();
        self.seen_nonces.insert(share.nonce);
        let epoch_shares = self.pending_shares_by_epoch.entry(epoch).or_default();
        epoch_shares.insert(share.custodian_id.clone(), share);

        let distinct_count = epoch_shares.len();
        if distinct_count < PHYSICAL_KILL_QUORUM_THRESHOLD {
            return Ok(PhysicalKillDecision::SubQuorumPending {
                epoch,
                valid_distinct_shares: distinct_count,
                required: PHYSICAL_KILL_QUORUM_THRESHOLD,
            });
        }

        let custodian_ids: Vec<String> = epoch_shares.keys().cloned().collect();
        let latch_record = WardenW2LatchRecord::build(
            "R-I07..R-I09",
            epoch,
            reason.clone(),
            custodian_ids.clone(),
            now,
        );
        let outcome_report = OutcomeReport::build(
            "R-I07..R-I09",
            OutcomeKind::PhysicalKillQuorumEngaged,
            epoch,
            custodian_ids,
            distinct_count as u8,
            PHYSICAL_KILL_QUORUM_THRESHOLD as u8,
            true,
            now,
            reason,
        );

        // Avança `min_accepted_epoch` somente quando uma época atinge quórum 3/5.
        self.min_accepted_epoch = self.min_accepted_epoch.max(epoch.saturating_add(1));
        self.pending_shares_by_epoch
            .retain(|&tracked_epoch, _| tracked_epoch >= self.min_accepted_epoch);

        // Falha fechada: trava localmente antes de propagar aos sinks W2/W4.
        self.latched = true;
        self.warden_w2
            .engage_persistent_latch(latch_record.clone())?;
        self.warden_w4.emit_outcome_report(outcome_report.clone())?;

        Ok(PhysicalKillDecision::QuorumReachedLatched {
            latch_record: Box::new(latch_record),
            outcome_report: Box::new(outcome_report),
        })
    }

    /// Exige confirmação explícita de que o quórum `3/5` foi atingido; falha fechado em sub-quórum.
    pub fn require_quorum_reached(&self) -> Result<(), PhysicalKillError> {
        if self.is_latched() {
            return Ok(());
        }
        Err(PhysicalKillError::SubQuorum {
            present: self.pending_distinct_shares(),
            required: PHYSICAL_KILL_QUORUM_THRESHOLD,
        })
    }

    /// Trata falha ou corrupção no canal físico entrando imediatamente em estado seguro/latched
    /// fail-closed no `Warden W2` e emitindo `OutcomeReport` no `Warden W4` (`R-I09`).
    pub fn report_physical_channel_fault(
        &mut self,
        fault: PhysicalChannelFault,
        now: MonotonicTimestampNs,
    ) -> Result<(WardenW2LatchRecord, OutcomeReport), PhysicalKillError> {
        let epoch = self
            .pending_shares_by_epoch
            .keys()
            .next_back()
            .copied()
            .unwrap_or(self.min_accepted_epoch.saturating_sub(1));
        let reason = fault.describe();
        let latch_record =
            WardenW2LatchRecord::build("R-I09", epoch, reason.clone(), Vec::new(), now);
        let outcome_report = OutcomeReport::build(
            "R-I09",
            OutcomeKind::PhysicalChannelFaultLatched,
            epoch,
            Vec::new(),
            self.pending_distinct_shares() as u8,
            PHYSICAL_KILL_QUORUM_THRESHOLD as u8,
            true,
            now,
            reason,
        );

        self.latched = true;
        self.warden_w2
            .engage_persistent_latch(latch_record.clone())?;
        self.warden_w4.emit_outcome_report(outcome_report.clone())?;
        Ok((latch_record, outcome_report))
    }

    /// Decodifica um pacote JSON bruto do canal físico; qualquer corrupção aciona latch seguro (`R-I09`).
    pub fn ingest_physical_channel_bytes(
        &mut self,
        raw: &[u8],
        now: MonotonicTimestampNs,
    ) -> Result<PhysicalKillDecision, PhysicalKillError> {
        match serde_json::from_slice::<PhysicalCustodianShare>(raw) {
            Ok(share) => self.submit_share(share, now),
            Err(err) => {
                let detail = format!("falha ao decodificar pacote do canal físico: {err}");
                let _ = self.report_physical_channel_fault(
                    PhysicalChannelFault::CorruptedFrame {
                        detail: detail.clone(),
                    },
                    now,
                );
                Err(PhysicalKillError::InvalidShare(detail))
            }
        }
    }

    /// Retorna `true` se o quórum ou o `Warden W2` estiver em estado latched seguro.
    #[must_use]
    pub fn is_latched(&self) -> bool {
        self.latched || self.warden_w2.is_latched()
    }

    /// Retorna a maior contagem atual de shares distintos válidos pendentes em uma única época.
    #[must_use]
    pub fn pending_distinct_shares(&self) -> usize {
        self.pending_shares_by_epoch
            .values()
            .map(BTreeMap::len)
            .max()
            .unwrap_or(0)
    }

    /// Expira formalmente épocas anteriores a `min_epoch`, descartando shares pendentes obsoletos.
    pub fn expire_epochs_before(&mut self, min_epoch: u64) {
        self.min_accepted_epoch = self.min_accepted_epoch.max(min_epoch);
        self.pending_shares_by_epoch
            .retain(|&tracked_epoch, _| tracked_epoch >= self.min_accepted_epoch);
    }
}
