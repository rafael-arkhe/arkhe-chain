//! Protocolo de beacon **`LEASH`** (`168B` / child `17B/s`, *deny-by-omission*, `R-I16`)
//! e verificador de **Kill Físico 3/5 custódios** (`R-I07..R-I09`), acoplados ao
//! `Warden W2` (latch persistente) e ao `Warden W4` (`OutcomeReport`).

use arkhe_safety_protocol::MonotonicTimestampNs;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};
use thiserror::Error;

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

/// Separador de domínio BLAKE3 para assinatura Ed25519 de [`LeashBeaconFrame`].
pub const LEASH_BEACON_SIGNING_DOMAIN: &[u8] = b"ARKHE:LEASH:BEACON:168B:v1\0";

/// Separador de domínio BLAKE3 para MAC autenticado de [`LeashChildBeaconFrame`].
pub const LEASH_CHILD_MAC_DOMAIN: &[u8] = b"ARKHE:LEASH:CHILD:17B:v1\0";

/// Separador de domínio BLAKE3 para assinatura Ed25519 de [`PhysicalCustodianShare`].
pub const PHYSICAL_KILL_SHARE_DOMAIN: &[u8] = b"ARKHE:PHYSICAL_KILL:SHARE:3OF5:v1\0";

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
    /// Constrói e assina um frame `LEASH` canônico de 168 bytes.
    pub fn sign(
        signing_key: &SigningKey,
        epoch: u64,
        monotonic_ts_ns: MonotonicTimestampNs,
        ttl_ms: u64,
        worker_id_hash: [u8; 32],
        nonce: [u8; 8],
    ) -> Result<Self, LeashError> {
        let _ = (
            signing_key,
            epoch,
            monotonic_ts_ns,
            ttl_ms,
            worker_id_hash,
            nonce,
        );
        unimplemented!("Commit 2: implementar assinatura canônica de LeashBeaconFrame (168B)")
    }

    /// Serializa o frame exatamente no envelope binário de 168 bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; LEASH_BEACON_FRAME_BYTES] {
        unimplemented!("Commit 2: implementar codificação binária de 168 bytes de LeashBeaconFrame")
    }

    /// Decodifica um slice de bytes exigindo tamanho exato de `168` bytes e cabeçalho válido.
    pub fn decode(bytes: &[u8]) -> Result<Self, LeashError> {
        let _ = bytes;
        unimplemented!("Commit 2: implementar decodificação fail-closed de LeashBeaconFrame (168B)")
    }

    /// Verifica a assinatura Ed25519 e a integridade do cabeçalho contra `expected_vk`.
    pub fn verify(&self, expected_vk: &VerifyingKey) -> Result<(), LeashError> {
        let _ = expected_vk;
        unimplemented!("Commit 2: implementar verificação Ed25519 de LeashBeaconFrame")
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
    /// Constrói e autentica um frame child `LEASH` de 17 bytes vinculado ao worker e chave do pai.
    #[must_use]
    pub fn build(worker_id_hash: [u8; 32], parent_pubkey: [u8; 32], epoch: u32, seq: u32) -> Self {
        let _ = (worker_id_hash, parent_pubkey, epoch, seq);
        unimplemented!(
            "Commit 2: implementar construção autenticada de LeashChildBeaconFrame (17B)"
        )
    }

    /// Serializa o frame child exatamente em 17 bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; LEASH_CHILD_BEACON_BYTES] {
        unimplemented!(
            "Commit 2: implementar codificação binária de 17 bytes de LeashChildBeaconFrame"
        )
    }

    /// Decodifica um slice exigindo exatamente `17` bytes e tag `0x17`.
    pub fn decode(bytes: &[u8]) -> Result<Self, LeashError> {
        let _ = bytes;
        unimplemented!(
            "Commit 2: implementar decodificação fail-closed de LeashChildBeaconFrame (17B)"
        )
    }

    /// Verifica o MAC autenticado do frame child.
    pub fn verify(
        &self,
        worker_id_hash: [u8; 32],
        parent_pubkey: [u8; 32],
    ) -> Result<(), LeashError> {
        let _ = (worker_id_hash, parent_pubkey);
        unimplemented!("Commit 2: implementar verificação de MAC de LeashChildBeaconFrame")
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
        let _ = path;
        unimplemented!("Commit 2: implementar persistência em disco do Warden W2 latch")
    }
}

impl WardenW2LatchSink for InMemoryWardenW2Latch {
    fn engage_persistent_latch(
        &self,
        record: WardenW2LatchRecord,
    ) -> Result<(), PhysicalKillError> {
        let _ = (&self.latched, &self.record, &self.persist_path, record);
        unimplemented!("Commit 2: implementar engage_persistent_latch em InMemoryWardenW2Latch")
    }

    fn is_latched(&self) -> bool {
        self.latched.load(Ordering::Acquire)
    }

    fn latch_record(&self) -> Option<WardenW2LatchRecord> {
        self.record.lock().unwrap().clone()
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
        self.reports.lock().unwrap().clone()
    }
}

impl WardenW4OutcomeSink for InMemoryWardenW4Sink {
    fn emit_outcome_report(&self, report: OutcomeReport) -> Result<(), PhysicalKillError> {
        let _ = (&self.reports, report);
        unimplemented!("Commit 2: implementar emit_outcome_report em InMemoryWardenW4Sink")
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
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
    max_window_ns: u64,
    warden_w2: Option<Arc<dyn WardenW2LatchSink>>,
    warden_w4: Option<Arc<dyn WardenW4OutcomeSink>>,
    workers: BTreeMap<[u8; 32], WorkerLivenessEntry>,
    last_observed_now: Option<MonotonicTimestampNs>,
    clock_fault_latched: bool,
}

impl LeashLivenessGate {
    /// Cria um portão `LEASH` com janela máxima monotônica (em milissegundos).
    #[must_use]
    pub fn new(trusted_signer: VerifyingKey, max_window_ms: u64) -> Self {
        Self {
            trusted_signer,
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

    /// Ingere um frame binário `LEASH` (`168B`) autenticado e atualiza a janela monotônica do worker.
    pub fn ingest_beacon_bytes(
        &mut self,
        raw: &[u8],
        now: MonotonicTimestampNs,
    ) -> Result<LeashBeaconFrame, LeashError> {
        let _ = (
            &self.trusted_signer,
            self.max_window_ns,
            &self.warden_w2,
            &self.warden_w4,
            &mut self.workers,
            &mut self.last_observed_now,
            &mut self.clock_fault_latched,
            raw,
            now,
        );
        unimplemented!("Commit 2: implementar ingest_beacon_bytes (168B) em LeashLivenessGate")
    }

    /// Ingere um frame binário child `LEASH` (`17B`, taxa máxima `17B/s`) para o worker especificado.
    pub fn ingest_child_beacon_bytes(
        &mut self,
        worker_id_hash: [u8; 32],
        raw: &[u8],
        now: MonotonicTimestampNs,
    ) -> Result<LeashChildBeaconFrame, LeashError> {
        let _ = (worker_id_hash, raw, now);
        unimplemented!(
            "Commit 2: implementar ingest_child_beacon_bytes (17B/s) em LeashLivenessGate"
        )
    }

    /// Verifica *deny-by-omission* se o worker/capability pode executar em `now`.
    pub fn authorize_worker(
        &self,
        worker_id_hash: [u8; 32],
        now: MonotonicTimestampNs,
    ) -> Result<(), LeashError> {
        let _ = (worker_id_hash, now);
        unimplemented!(
            "Commit 2: implementar authorize_worker (deny-by-omission) em LeashLivenessGate"
        )
    }

    /// Atalho booleano fail-closed para [`Self::authorize_worker`].
    #[must_use]
    pub fn is_worker_alive(&self, worker_id_hash: [u8; 32], now: MonotonicTimestampNs) -> bool {
        self.authorize_worker(worker_id_hash, now).is_ok()
    }
}

/// Share assinado de um dos 5 custódios físicos para acionamento de Kill Físico (`R-I07..R-I09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Constrói e assina um share de custódio físico com Ed25519 + separação de domínio BLAKE3.
    pub fn sign(
        custodian_id: impl Into<String>,
        signing_key: &SigningKey,
        epoch: u64,
        nonce: [u8; 16],
        reason: impl Into<String>,
        issued_at_ns: MonotonicTimestampNs,
    ) -> Result<Self, PhysicalKillError> {
        let _ = (
            custodian_id,
            signing_key,
            epoch,
            nonce,
            reason,
            issued_at_ns,
        );
        unimplemented!("Commit 2: implementar PhysicalCustodianShare::sign")
    }

    /// Verifica a integridade dos campos e a assinatura Ed25519 contra `expected_vk`.
    pub fn verify(&self, expected_vk: &VerifyingKey) -> Result<(), PhysicalKillError> {
        let _ = expected_vk;
        unimplemented!("Commit 2: implementar PhysicalCustodianShare::verify")
    }
}

/// Tipos de falha ou corrupção detectados no canal físico de Kill (`R-I09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PhysicalChannelFault {
    CorruptedFrame { detail: String },
    LinkDisconnected { detail: String },
    ChecksumMismatch { detail: String },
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
        latch_record: WardenW2LatchRecord,
        outcome_report: OutcomeReport,
    },
}

/// Verificador de Kill Físico com limiar estrito 3-de-5 custódios distintos (`R-I07..R-I09`).
pub struct PhysicalKillQuorum {
    custodians: BTreeMap<String, VerifyingKey>,
    warden_w2: Arc<dyn WardenW2LatchSink>,
    warden_w4: Arc<dyn WardenW4OutcomeSink>,
    active_epoch: Option<u64>,
    pending_shares: BTreeMap<String, PhysicalCustodianShare>,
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
        let _ = (custodians, warden_w2, warden_w4);
        unimplemented!(
            "Commit 2: implementar validação 5 custódios distintos em PhysicalKillQuorum::new"
        )
    }

    /// Submete um share assinado de custódio físico, aplicando anti-replay de custódio e nonce.
    pub fn submit_share(
        &mut self,
        share: PhysicalCustodianShare,
        now: MonotonicTimestampNs,
    ) -> Result<PhysicalKillDecision, PhysicalKillError> {
        let _ = (
            &self.custodians,
            &self.warden_w2,
            &self.warden_w4,
            &mut self.active_epoch,
            &mut self.pending_shares,
            &mut self.seen_nonces,
            &mut self.latched,
            share,
            now,
        );
        unimplemented!("Commit 2: implementar submit_share (quórum 3/5 + Warden W2/W4)")
    }

    /// Exige confirmação explícita de que o quórum `3/5` foi atingido; falha fechado em sub-quórum.
    pub fn require_quorum_reached(&self) -> Result<(), PhysicalKillError> {
        unimplemented!("Commit 2: implementar require_quorum_reached fail-closed")
    }

    /// Trata falha ou corrupção no canal físico entrando imediatamente em estado seguro/latched
    /// fail-closed no `Warden W2` e emitindo `OutcomeReport` no `Warden W4` (`R-I09`).
    pub fn report_physical_channel_fault(
        &mut self,
        fault: PhysicalChannelFault,
        now: MonotonicTimestampNs,
    ) -> Result<(WardenW2LatchRecord, OutcomeReport), PhysicalKillError> {
        let _ = (fault, now);
        unimplemented!("Commit 2: implementar report_physical_channel_fault fail-closed (R-I09)")
    }

    /// Decodifica um pacote JSON bruto do canal físico; qualquer corrupção aciona latch seguro (`R-I09`).
    pub fn ingest_physical_channel_bytes(
        &mut self,
        raw: &[u8],
        now: MonotonicTimestampNs,
    ) -> Result<PhysicalKillDecision, PhysicalKillError> {
        let _ = (raw, now);
        unimplemented!("Commit 2: implementar ingest_physical_channel_bytes fail-closed (R-I09)")
    }

    /// Retorna `true` se o quórum ou o `Warden W2` estiver em estado latched seguro.
    #[must_use]
    pub fn is_latched(&self) -> bool {
        self.latched || self.warden_w2.is_latched()
    }

    /// Retorna a contagem atual de shares distintos válidos pendentes.
    #[must_use]
    pub fn pending_distinct_shares(&self) -> usize {
        self.pending_shares.len()
    }
}
