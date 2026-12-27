//! Embedded RISC Zero `3.1.0` BN254 Groth16 prover crate for Arkhe P2P services.
//!
//! Embeds the reproducibly-compiled `riscv32im-risc0-zkvm-elf` guest binary from
//! `p2p/crates/common/arkhe-zkvm-guest/elf/arkhe-zkvm-guest.elf`, computes its
//! deterministic `image_id` via `risc0_binfmt::compute_image_id`, runs fast local
//! pre-flight validation before consuming proving cycles, enforces a per-process
//! concurrency semaphore (default 1 active proof), and delegates Groth16 proving to
//! either a local `tokio::task::spawn_blocking` worker or a remote RISC Zero Bonsai
//! HTTP endpoint.

#[cfg(feature = "bonsai")]
mod bonsai;
#[cfg(all(feature = "local-prover", not(target_arch = "wasm32")))]
mod local;

pub use arkhe_zkvm_guest::{
    afir_receipt_v2_signing_payload, compute_quorum_certificate_hash, compute_validator_set_hash,
    compute_vote_signing_digest, execute_guest_request, hash_blake3, hash_keccak256,
    settlement_canonical_payload, tdx_report_data_commitment, verify_inference_claim,
    verify_mldsa65_settlement_batch, verify_openclaw_bft_quorum, zkml_public_inputs_commitment,
    AfirReceiptClaimInput, BftQuorumInput, BftQuorumPublicValues, GuestBftVote, GuestError,
    GuestJournalHeader, GuestProvenanceRoute, GuestQuorumCertificate, GuestRequest,
    GuestValidatorSet, InferenceClaimInput, InferencePublicValues, SettlementBatchInput,
    SettlementPublicValues, SettlementVoucher, TdxQuoteCollateralInput, ZkmlVerificationInput,
    AFIR_INFERENCE_FIPS204_CONTEXT, AFIR_RECEIPT_V2_DOMAIN, AFIR_RECEIPT_VERSION,
    BFT_QUORUM_WORKLOAD_DOMAIN, BFT_QUORUM_WORKLOAD_ID, GUEST_JOURNAL_HEADER_ABI_LEN,
    INFERENCE_CLAIM_WORKLOAD_DOMAIN, INFERENCE_CLAIM_WORKLOAD_ID, SETTLEMENT_DOMAIN,
    SETTLEMENT_FIPS204_CONTEXT, SETTLEMENT_WORKLOAD_DOMAIN, SETTLEMENT_WORKLOAD_ID,
    ZKVM_JOURNAL_ABI_VERSION,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Maximum serialized CBOR guest request size accepted by the prover and guest (8 MiB).
pub const MAX_GUEST_INPUT_BYTES: usize = 8 * 1024 * 1024;

/// Teto máximo de bytes aceito em respostas JSON do endpoint remoto Bonsai (1 MiB).
pub const MAX_BONSAI_RESPONSE_BYTES: usize = 1024 * 1024;

/// Default per-process maximum concurrent active Groth16 proofs.
pub const DEFAULT_MAX_CONCURRENT_PROOFS: usize = 1;

/// Canonical 4-byte RISC Zero `3.1.0` (`risc0-groth16 3.0.6`) verifier parameters selector
/// (`bytes4(Groth16ReceiptVerifierParameters::default().digest())`).
pub const RISC0_GROTH16_SELECTOR: [u8; 4] = [0xe7, 0x1e, 0x66, 0x20];

/// Pinned deterministic RISC Zero `image_id` of `p2p/crates/common/arkhe-zkvm-guest/elf/arkhe-zkvm-guest.elf`
/// (`e47d8fe12284451a03801e5e7653cb9e28eb9f0d4b30d3ba89c650c97737cedf`).
///
/// Recomputed on native builds by [`guest_image_id`] and validated in unit tests and CI.
pub const PINNED_GUEST_IMAGE_ID: [u8; 32] = [
    0xe4, 0x7d, 0x8f, 0xe1, 0x22, 0x84, 0x45, 0x1a, 0x03, 0x80, 0x1e, 0x5e, 0x76, 0x53, 0xcb, 0x9e,
    0x28, 0xeb, 0x9f, 0x0d, 0x4b, 0x30, 0xd3, 0xba, 0x89, 0xc6, 0x50, 0xc9, 0x77, 0x37, 0xce, 0xdf,
];

/// Reproducibly-compiled RISC Zero guest ELF binary for P2P settlement, BFT quorum, and inference.
#[cfg(not(target_arch = "wasm32"))]
pub const P2P_ZKVM_GUEST_ELF: &[u8] =
    include_bytes!("../../arkhe-zkvm-guest/elf/arkhe-zkvm-guest.elf");

/// Combined RISC Zero v2/v3 `ProgramBinary` (user ELF + `V1COMPAT_ELF` kernel).
#[cfg(all(feature = "local-prover", not(target_arch = "wasm32")))]
pub fn guest_program_binary() -> &'static [u8] {
    static PROGRAM_BINARY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    PROGRAM_BINARY.get_or_init(|| {
        risc0_binfmt::ProgramBinary::new(P2P_ZKVM_GUEST_ELF, risc0_zkos_v1compat::V1COMPAT_ELF)
            .encode()
    })
}

/// Deterministic RISC Zero guest `image_id` derived from the embedded guest ELF.
pub fn guest_image_id() -> [u8; 32] {
    #[cfg(all(feature = "local-prover", not(target_arch = "wasm32")))]
    {
        static IMAGE_ID: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
        *IMAGE_ID.get_or_init(|| {
            let digest = risc0_binfmt::compute_image_id(guest_program_binary())
                .expect("compiled P2P zkVM guest ELF must have a valid RISC Zero image ID");
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(digest.as_bytes());
            bytes
        })
    }
    #[cfg(not(all(feature = "local-prover", not(target_arch = "wasm32"))))]
    {
        PINNED_GUEST_IMAGE_ID
    }
}

/// Errors returned by [`EmbeddedZkvmProver`].
#[derive(thiserror::Error, Debug)]
pub enum ProverError {
    #[error("Validação pré-voo do guest zkVM falhou: {0}")]
    PreflightFailed(#[from] GuestError),
    #[error("Falha ao serializar requisição CBOR para o guest zkVM: {0}")]
    Serialization(String),
    #[error("Entrada do guest zkVM excede o limite de {max} bytes (recebido {actual})")]
    InputTooLarge { actual: usize, max: usize },
    #[error("Configuração de provador inválida: {0}")]
    InvalidConfig(String),
    #[error("Backend de prova não habilitado nesta compilação: {0}")]
    BackendUnavailable(&'static str),
    #[error("Semáforo de concorrência do provador fechado")]
    ConcurrencyLimiterClosed,
    #[error("Falha na tarefa de prova local em segundo plano: {0}")]
    TaskJoin(String),
    #[error("Falha na geração de prova RISC Zero: {0}")]
    ProvingFailed(String),
    #[error("Recibo RISC Zero inválido ou rejeitado (modo dev desabilitado): {0}")]
    ReceiptVerificationFailed(String),
    #[error("Journal do guest zkVM divergiu dos valores públicos esperados")]
    JournalMismatch,
    #[error("Cabeçalho do journal zkVM inválido: {0}")]
    InvalidJournalHeader(String),
    #[error("workload_id do journal zkVM diverge do esperado")]
    WorkloadIdMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    #[error(
        "abi_version do journal zkVM diverge da esperada: esperado {expected}, recebido {actual}"
    )]
    AbiVersionMismatch { expected: u64, actual: u64 },
    #[error("Falha na comunicação HTTP com o endpoint Bonsai: {0}")]
    BonsaiHttp(String),
}

/// Configurable proving backend for [`EmbeddedZkvmProver`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverBackend {
    /// Local RISC Zero `3.1.0` Groth16 proving offloaded to `tokio::task::spawn_blocking`.
    Local {
        /// Optional RISC Zero segment limit exponent (default: `Some(20)`).
        segment_limit_po2: Option<u32>,
    },
    /// Remote RISC Zero Bonsai async HTTP proving API.
    Bonsai {
        /// Base URL of the Bonsai API (e.g. `https://api.bonsai.xyz`).
        api_url: String,
        /// Bonsai API key (`x-api-key` header).
        api_key: String,
        /// Status polling interval in milliseconds.
        poll_interval_ms: u64,
        /// Maximum end-to-end proving wait timeout in seconds.
        timeout_secs: u64,
    },
}

/// Configuration for [`EmbeddedZkvmProver`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProverConfig {
    pub backend: ProverBackend,
    /// Per-process concurrency limit enforced by a Tokio semaphore (default `1`).
    pub max_concurrent_proofs: usize,
    /// Lista opcional de hosts autorizados para destinos de `PUT` pré-assinados do Bonsai.
    ///
    /// Quando configurada (`Some`), apenas URLs pré-assinadas cujo host normalizado corresponda a
    /// uma entrada exata (ex.: `s3.us-west-2.amazonaws.com`) ou wildcard de subdomínio
    /// (ex.: `*.s3.amazonaws.com`) são aceitas. Uma lista vazia (`Some(vec![])`) bloqueia todos os
    /// `PUT` pré-assinados (fail-closed).
    pub presigned_host_allowlist: Option<Vec<String>>,
}

impl ProverConfig {
    /// Creates a local Groth16 prover configuration with concurrency limit `1`.
    pub fn local() -> Self {
        Self {
            backend: ProverBackend::Local {
                segment_limit_po2: Some(20),
            },
            max_concurrent_proofs: DEFAULT_MAX_CONCURRENT_PROOFS,
            presigned_host_allowlist: None,
        }
    }

    /// Creates a remote Bonsai HTTP prover configuration with concurrency limit `1`.
    pub fn bonsai(api_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            backend: ProverBackend::Bonsai {
                api_url: api_url.into(),
                api_key: api_key.into(),
                poll_interval_ms: 1_000,
                timeout_secs: 600,
            },
            max_concurrent_proofs: DEFAULT_MAX_CONCURRENT_PROOFS,
            presigned_host_allowlist: None,
        }
    }

    /// Overrides the per-process maximum concurrent proofs (must be `>= 1`).
    pub fn with_max_concurrent_proofs(mut self, max_concurrent_proofs: usize) -> Self {
        self.max_concurrent_proofs = max_concurrent_proofs.max(1);
        self
    }

    /// Define explicitamente a lista de hosts permitidos para URLs `PUT` pré-assinadas do Bonsai.
    pub fn with_presigned_host_allowlist<I, S>(mut self, allowlist: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.presigned_host_allowlist = Some(allowlist.into_iter().map(Into::into).collect());
        self
    }

    /// Loads configuration from standard service environment variables:
    /// - `ARKHE_ZKVM_PROVER_BACKEND`: `"local"` (default) or `"bonsai"`
    /// - `ARKHE_ZKVM_MAX_CONCURRENT_PROOFS`: positive integer (default `1`)
    /// - `ARKHE_ZKVM_SEGMENT_LIMIT_PO2`: optional u32 for local backend
    /// - `BONSAI_API_URL`, `BONSAI_API_KEY`, `BONSAI_POLL_INTERVAL_MS`, `BONSAI_TIMEOUT_SECS`
    /// - `BONSAI_PRESIGNED_HOST_ALLOWLIST`: lista separada por vírgulas de hosts permitidos para `PUT` pré-assinados
    pub fn from_env() -> Result<Self, ProverError> {
        let max_concurrent_proofs = match std::env::var("ARKHE_ZKVM_MAX_CONCURRENT_PROOFS") {
            Ok(raw) => {
                let parsed = raw.parse::<usize>().map_err(|_| {
                    ProverError::InvalidConfig(format!(
                        "ARKHE_ZKVM_MAX_CONCURRENT_PROOFS inválido: '{raw}'"
                    ))
                })?;
                if parsed == 0 {
                    return Err(ProverError::InvalidConfig(
                        "ARKHE_ZKVM_MAX_CONCURRENT_PROOFS deve ser >= 1".into(),
                    ));
                }
                parsed
            }
            Err(_) => DEFAULT_MAX_CONCURRENT_PROOFS,
        };

        let backend_name = std::env::var("ARKHE_ZKVM_PROVER_BACKEND")
            .unwrap_or_else(|_| {
                if std::env::var("BONSAI_API_URL").is_ok()
                    && std::env::var("BONSAI_API_KEY").is_ok()
                {
                    "bonsai".to_string()
                } else {
                    "local".to_string()
                }
            })
            .to_ascii_lowercase();

        let backend = match backend_name.as_str() {
            "local" => {
                let segment_limit_po2 = match std::env::var("ARKHE_ZKVM_SEGMENT_LIMIT_PO2") {
                    Ok(raw) => Some(raw.parse::<u32>().map_err(|_| {
                        ProverError::InvalidConfig(format!(
                            "ARKHE_ZKVM_SEGMENT_LIMIT_PO2 inválido: '{raw}'"
                        ))
                    })?),
                    Err(_) => Some(20),
                };
                ProverBackend::Local { segment_limit_po2 }
            }
            "bonsai" => {
                let api_url = std::env::var("BONSAI_API_URL").map_err(|_| {
                    ProverError::InvalidConfig(
                        "BONSAI_API_URL obrigatório para backend bonsai".into(),
                    )
                })?;
                let api_key = std::env::var("BONSAI_API_KEY").map_err(|_| {
                    ProverError::InvalidConfig(
                        "BONSAI_API_KEY obrigatório para backend bonsai".into(),
                    )
                })?;
                let poll_interval_ms = std::env::var("BONSAI_POLL_INTERVAL_MS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1_000);
                let timeout_secs = std::env::var("BONSAI_TIMEOUT_SECS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(600);
                ProverBackend::Bonsai {
                    api_url,
                    api_key,
                    poll_interval_ms,
                    timeout_secs,
                }
            }
            other => {
                return Err(ProverError::InvalidConfig(format!(
                    "ARKHE_ZKVM_PROVER_BACKEND desconhecido: '{other}' (esperado 'local' ou 'bonsai')"
                )));
            }
        };

        let presigned_host_allowlist = match std::env::var("BONSAI_PRESIGNED_HOST_ALLOWLIST") {
            Ok(raw) => {
                let entries: Vec<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|entry| !entry.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                if entries.is_empty() {
                    return Err(ProverError::InvalidConfig(
                        "BONSAI_PRESIGNED_HOST_ALLOWLIST definida, mas vazia".into(),
                    ));
                }
                Some(entries)
            }
            Err(_) => None,
        };

        Ok(Self {
            backend,
            max_concurrent_proofs,
            presigned_host_allowlist,
        })
    }
}

/// Verified Groth16 proof artifact ready for submission to `ArkheZkVerifier.sol`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofOutput {
    /// Deterministic RISC Zero guest `image_id` (passed as `programVKey` to `ArkheZkVerifier.sol`).
    pub image_id: [u8; 32],
    /// Canonical Solidity ABI-encoded journal committed by the guest (`publicValues`).
    pub public_values: Vec<u8>,
    /// Canonical 260-byte RISC Zero Groth16 seal (`selector[4] || proof[256]`) for `ArkheZkVerifier.sol`.
    pub proof_bytes: Vec<u8>,
    /// Raw 256-byte BN254 Groth16 proof `(A, B, C)`.
    pub raw_seal: Vec<u8>,
    /// SHA-256 digest of `public_values` (`journalDigest`).
    pub journal_digest: [u8; 32],
}

/// Encodes a [`GuestRequest`] into the length-prefixed CBOR frame expected by `arkhe-zkvm-guest`.
pub fn encode_guest_input_frame(request: &GuestRequest) -> Result<Vec<u8>, ProverError> {
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(request, &mut cbor_bytes)
        .map_err(|e| ProverError::Serialization(e.to_string()))?;

    if cbor_bytes.len() > MAX_GUEST_INPUT_BYTES {
        return Err(ProverError::InputTooLarge {
            actual: cbor_bytes.len(),
            max: MAX_GUEST_INPUT_BYTES,
        });
    }

    let len = u32::try_from(cbor_bytes.len()).map_err(|_| ProverError::InputTooLarge {
        actual: cbor_bytes.len(),
        max: MAX_GUEST_INPUT_BYTES,
    })?;

    let mut frame = Vec::with_capacity(4 + cbor_bytes.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&cbor_bytes);
    Ok(frame)
}

/// Builds the canonical 260-byte `ArkheZkVerifier.sol` seal (`selector || raw_seal`).
pub fn encode_canonical_risc0_seal(selector: [u8; 4], raw_seal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + raw_seal.len());
    out.extend_from_slice(&selector);
    out.extend_from_slice(raw_seal);
    out
}

/// Computes `sha256(public_values)`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Decodifica e valida fail-closed o cabeçalho [`GuestJournalHeader`] de um journal público
/// emitido pelo `arkhe-zkvm-guest`, exigindo correspondência exata com `expected_workload_id`
/// e com a versão canônica [`ZKVM_JOURNAL_ABI_VERSION`].
pub fn verify_journal_header(
    journal: &[u8],
    expected_workload_id: [u8; 32],
) -> Result<GuestJournalHeader, ProverError> {
    verify_journal_header_with_version(journal, expected_workload_id, ZKVM_JOURNAL_ABI_VERSION)
}

/// Decodifica e valida fail-closed o cabeçalho [`GuestJournalHeader`] de um journal público
/// contra um `workload_id` e uma `abi_version` explicitamente esperados.
pub fn verify_journal_header_with_version(
    journal: &[u8],
    expected_workload_id: [u8; 32],
    expected_abi_version: u64,
) -> Result<GuestJournalHeader, ProverError> {
    if expected_workload_id == [0u8; 32] {
        return Err(ProverError::InvalidJournalHeader(
            "expected_workload_id não pode ser todo zero".into(),
        ));
    }
    let header = GuestJournalHeader::abi_decode_prefix(journal)
        .map_err(|e| ProverError::InvalidJournalHeader(e.to_string()))?;
    if header.workload_id == [0u8; 32] {
        return Err(ProverError::InvalidJournalHeader(
            "workload_id no journal não pode ser todo zero".into(),
        ));
    }
    if header.workload_id != expected_workload_id {
        return Err(ProverError::WorkloadIdMismatch {
            expected: expected_workload_id,
            actual: header.workload_id,
        });
    }
    if header.abi_version != expected_abi_version {
        return Err(ProverError::AbiVersionMismatch {
            expected: expected_abi_version,
            actual: header.abi_version,
        });
    }
    Ok(header)
}

impl ProofOutput {
    /// Valida fail-closed o cabeçalho [`GuestJournalHeader`] comprometido em `public_values`.
    pub fn verify_header(
        &self,
        expected_workload_id: [u8; 32],
    ) -> Result<GuestJournalHeader, ProverError> {
        verify_journal_header(&self.public_values, expected_workload_id)
    }
}

/// Shared embedded RISC Zero prover handle safe to clone and share across P2P service tasks.
#[derive(Clone, Debug)]
pub struct EmbeddedZkvmProver {
    config: ProverConfig,
    semaphore: Arc<Semaphore>,
}

impl EmbeddedZkvmProver {
    /// Constructs an embedded prover with the given configuration and per-process concurrency semaphore.
    pub fn new(config: ProverConfig) -> Result<Self, ProverError> {
        if config.max_concurrent_proofs == 0 {
            return Err(ProverError::InvalidConfig(
                "max_concurrent_proofs deve ser >= 1".into(),
            ));
        }
        let permits = config.max_concurrent_proofs;
        Ok(Self {
            config,
            semaphore: Arc::new(Semaphore::new(permits)),
        })
    }

    /// Constructs an embedded prover from environment variables via [`ProverConfig::from_env`].
    pub fn from_env() -> Result<Self, ProverError> {
        Self::new(ProverConfig::from_env()?)
    }

    /// Returns the active prover configuration.
    pub fn config(&self) -> &ProverConfig {
        &self.config
    }

    /// Returns the deterministic guest `image_id`.
    pub fn image_id(&self) -> [u8; 32] {
        guest_image_id()
    }

    /// Returns the number of currently available concurrency semaphore permits.
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Retorna o `workload_id` canônico esperado para uma requisição de guest.
    pub fn expected_workload_id(request: &GuestRequest) -> [u8; 32] {
        match request {
            GuestRequest::SettlementBatch(_) => SETTLEMENT_WORKLOAD_ID,
            GuestRequest::BftQuorum(_) => BFT_QUORUM_WORKLOAD_ID,
            GuestRequest::InferenceClaim(_) => INFERENCE_CLAIM_WORKLOAD_ID,
        }
    }

    /// Runs fast local pre-flight validation without invoking the zkVM prover.
    pub fn preflight(&self, request: &GuestRequest) -> Result<Vec<u8>, ProverError> {
        let journal = execute_guest_request(request)?;
        verify_journal_header(&journal, Self::expected_workload_id(request))?;
        Ok(journal)
    }

    /// Executes the embedded RISC-V guest inside the local RISC Zero executor (without Groth16
    /// shrink-wrapping) and returns the committed ABI-encoded journal bytes.
    #[cfg(all(feature = "local-prover", not(target_arch = "wasm32")))]
    pub async fn execute_in_zkvm(&self, request: GuestRequest) -> Result<Vec<u8>, ProverError> {
        let expected_workload_id = Self::expected_workload_id(&request);
        let expected_public_values = self.preflight(&request)?;
        let input_frame = encode_guest_input_frame(&request)?;
        let _permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ProverError::ConcurrencyLimiterClosed)?;

        local::execute_in_zkvm(input_frame, expected_workload_id, expected_public_values).await
    }

    /// Runs pre-flight validation, acquires the per-process concurrency semaphore, and generates
    /// a real RISC Zero `3.1.0` BN254 Groth16 proof via the configured backend.
    pub async fn prove(&self, request: GuestRequest) -> Result<ProofOutput, ProverError> {
        // 1. Fast-fail pre-flight check before acquiring semaphore or spawning proving cycles.
        let expected_workload_id = Self::expected_workload_id(&request);
        let expected_public_values = self.preflight(&request)?;
        let input_frame = encode_guest_input_frame(&request)?;

        // 2. Enforce per-process concurrency cap so proving never exhausts node RAM or Tokio workers.
        let _permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ProverError::ConcurrencyLimiterClosed)?;

        // 3. Dispatch to local spawn_blocking or remote Bonsai HTTP backend.
        match &self.config.backend {
            ProverBackend::Local { segment_limit_po2 } => {
                #[cfg(all(feature = "local-prover", not(target_arch = "wasm32")))]
                {
                    local::prove_local_groth16(
                        input_frame,
                        expected_workload_id,
                        expected_public_values,
                        *segment_limit_po2,
                    )
                    .await
                }
                #[cfg(not(all(feature = "local-prover", not(target_arch = "wasm32"))))]
                {
                    let _ = (
                        input_frame,
                        expected_workload_id,
                        expected_public_values,
                        segment_limit_po2,
                    );
                    Err(ProverError::BackendUnavailable(
                        "habilite a feature Cargo `local-prover` em alvos nativos para prova local",
                    ))
                }
            }
            ProverBackend::Bonsai {
                api_url,
                api_key,
                poll_interval_ms,
                timeout_secs,
            } => {
                #[cfg(feature = "bonsai")]
                {
                    bonsai::prove_via_bonsai(
                        api_url,
                        api_key,
                        *poll_interval_ms,
                        *timeout_secs,
                        self.config.presigned_host_allowlist.as_deref(),
                        input_frame,
                        expected_workload_id,
                        expected_public_values,
                    )
                    .await
                }
                #[cfg(not(feature = "bonsai"))]
                {
                    let _ = (
                        api_url,
                        api_key,
                        poll_interval_ms,
                        timeout_secs,
                        input_frame,
                        expected_workload_id,
                        expected_public_values,
                    );
                    Err(ProverError::BackendUnavailable(
                        "habilite a feature Cargo `bonsai` para prova remota via Bonsai",
                    ))
                }
            }
        }
    }

    /// Convenience helper for `GuestRequest::SettlementBatch`.
    pub async fn prove_settlement_batch(
        &self,
        input: SettlementBatchInput,
    ) -> Result<ProofOutput, ProverError> {
        self.prove(GuestRequest::SettlementBatch(input)).await
    }

    /// Convenience helper for `GuestRequest::BftQuorum`.
    pub async fn prove_bft_quorum(
        &self,
        input: BftQuorumInput,
    ) -> Result<ProofOutput, ProverError> {
        self.prove(GuestRequest::BftQuorum(input)).await
    }

    /// Convenience helper for `GuestRequest::InferenceClaim`.
    pub async fn prove_inference_claim(
        &self,
        input: InferenceClaimInput,
    ) -> Result<ProofOutput, ProverError> {
        self.prove(GuestRequest::InferenceClaim(input)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_rejects_zkvm_journal_with_mismatched_workload_id_or_abi_version() {
        // Garante alinhamento determinístico entre domínios e constantes de workload_id.
        assert_eq!(
            SETTLEMENT_WORKLOAD_ID,
            hash_blake3(SETTLEMENT_WORKLOAD_DOMAIN)
        );
        assert_eq!(
            BFT_QUORUM_WORKLOAD_ID,
            hash_blake3(BFT_QUORUM_WORKLOAD_DOMAIN)
        );
        assert_eq!(
            INFERENCE_CLAIM_WORKLOAD_ID,
            hash_blake3(INFERENCE_CLAIM_WORKLOAD_DOMAIN)
        );

        let settlement_pv = SettlementPublicValues {
            header: GuestJournalHeader::new(SETTLEMENT_WORKLOAD_ID),
            chain_id: 31_337,
            verifying_contract: [0x11; 20],
            channel_id: [0x22; 32],
            sender_pubkey_hash: [0x33; 32],
            cumulative_amount: 1_000,
            nonce: 7,
        };
        let settlement_journal = settlement_pv.abi_encode();
        assert_eq!(settlement_journal.len(), 8 * 32);

        let bft_pv = BftQuorumPublicValues {
            header: GuestJournalHeader::new(BFT_QUORUM_WORKLOAD_ID),
            chain_id: 31_337,
            governance_contract: [0x44; 20],
            validator_set_hash: [0x55; 32],
            epoch: 1,
            proposal_id: [0x66; 32],
            round: 2,
            approve: true,
            signed_weight: 3,
            total_weight: 4,
            certificate_hash: [0x77; 32],
        };
        let bft_journal = bft_pv.abi_encode();
        assert_eq!(bft_journal.len(), 12 * 32);

        let inference_pv = InferencePublicValues {
            header: GuestJournalHeader::new(INFERENCE_CLAIM_WORKLOAD_ID),
            chain_id: 31_337,
            verifying_contract: [0x88; 20],
            inference_root: [0x99; 32],
            model_weights_cid_hash: [0xAA; 32],
            provenance_route: GuestProvenanceRoute::AfirDefault,
            proof_digest: [0xBB; 32],
            measurement_digest: [0x00; 32],
            prover_pubkey_hash: [0xCC; 32],
        };
        let inference_journal = inference_pv.abi_encode();
        assert_eq!(inference_journal.len(), 10 * 32);

        // 1. Journals válidos com workload_id e abi_version corretos são aceitos.
        assert_eq!(
            verify_journal_header(&settlement_journal, SETTLEMENT_WORKLOAD_ID).unwrap(),
            GuestJournalHeader::new(SETTLEMENT_WORKLOAD_ID)
        );
        assert_eq!(
            verify_journal_header(&bft_journal, BFT_QUORUM_WORKLOAD_ID).unwrap(),
            GuestJournalHeader::new(BFT_QUORUM_WORKLOAD_ID)
        );
        assert_eq!(
            verify_journal_header(&inference_journal, INFERENCE_CLAIM_WORKLOAD_ID).unwrap(),
            GuestJournalHeader::new(INFERENCE_CLAIM_WORKLOAD_ID)
        );

        // 2. Journal emitido por outro workload (confusão entre programas) é rejeitado fail-closed.
        let cross_workload_err = verify_journal_header(&bft_journal, SETTLEMENT_WORKLOAD_ID)
            .expect_err("journal BFT não pode ser aceito como Settlement");
        assert!(matches!(
            cross_workload_err,
            ProverError::WorkloadIdMismatch {
                expected,
                actual,
            } if expected == SETTLEMENT_WORKLOAD_ID && actual == BFT_QUORUM_WORKLOAD_ID
        ));

        // 3. Adulteração de 1 bit no workload_id é rejeitada fail-closed.
        let mut tampered_workload = settlement_journal.clone();
        tampered_workload[0] ^= 0x01;
        assert!(matches!(
            verify_journal_header(&tampered_workload, SETTLEMENT_WORKLOAD_ID),
            Err(ProverError::WorkloadIdMismatch { .. })
        ));

        // 4. abi_version divergente (futura ou zero) é rejeitada fail-closed.
        let mut future_abi_pv = settlement_pv.clone();
        future_abi_pv.header.abi_version = ZKVM_JOURNAL_ABI_VERSION + 1;
        let future_abi_err =
            verify_journal_header(&future_abi_pv.abi_encode(), SETTLEMENT_WORKLOAD_ID)
                .expect_err("abi_version futura deve ser rejeitada");
        assert!(matches!(
            future_abi_err,
            ProverError::AbiVersionMismatch {
                expected,
                actual,
            } if expected == ZKVM_JOURNAL_ABI_VERSION && actual == ZKVM_JOURNAL_ABI_VERSION + 1
        ));

        let mut zero_abi_pv = inference_pv.clone();
        zero_abi_pv.header.abi_version = 0;
        assert!(matches!(
            verify_journal_header(&zero_abi_pv.abi_encode(), INFERENCE_CLAIM_WORKLOAD_ID),
            Err(ProverError::AbiVersionMismatch {
                expected: ZKVM_JOURNAL_ABI_VERSION,
                actual: 0,
            })
        ));

        // 5. Journal legado sem cabeçalho (apenas 6 palavras de payload) é rejeitado fail-closed.
        let legacy_headerless = &settlement_journal[GUEST_JOURNAL_HEADER_ABI_LEN..];
        assert!(verify_journal_header(legacy_headerless, SETTLEMENT_WORKLOAD_ID).is_err());

        // 6. workload_id zerado, journal truncado ou padding não-zero em abi_version falham closed.
        let mut zero_workload_pv = bft_pv;
        zero_workload_pv.header.workload_id = [0u8; 32];
        assert!(matches!(
            verify_journal_header(&zero_workload_pv.abi_encode(), BFT_QUORUM_WORKLOAD_ID),
            Err(ProverError::InvalidJournalHeader(_))
        ));
        assert!(matches!(
            verify_journal_header(&settlement_journal[..32], SETTLEMENT_WORKLOAD_ID),
            Err(ProverError::InvalidJournalHeader(_))
        ));
        let mut dirty_padding = settlement_journal;
        dirty_padding[32] = 0x01;
        assert!(matches!(
            verify_journal_header(&dirty_padding, SETTLEMENT_WORKLOAD_ID),
            Err(ProverError::InvalidJournalHeader(_))
        ));
    }
}
