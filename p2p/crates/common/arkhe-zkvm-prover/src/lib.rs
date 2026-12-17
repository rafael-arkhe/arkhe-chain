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
    afir_claim_payload, compute_quorum_certificate_hash, compute_validator_set_hash,
    compute_vote_signing_digest, execute_guest_request, hash_blake3, settlement_canonical_payload,
    tdx_report_data_commitment, verify_inference_claim, verify_mldsa65_settlement_batch,
    verify_openclaw_bft_quorum, zkml_public_inputs_commitment, BftQuorumInput,
    BftQuorumPublicValues, GuestBftVote, GuestError, GuestProvenanceRoute, GuestQuorumCertificate,
    GuestRequest, GuestValidatorSet, InferenceClaimInput, InferencePublicValues,
    SettlementBatchInput, SettlementPublicValues, SettlementVoucher, TdxQuoteCollateralInput,
    ZkmlVerificationInput, AFIR_INFERENCE_FIPS204_CONTEXT, SETTLEMENT_DOMAIN,
    SETTLEMENT_FIPS204_CONTEXT,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Maximum serialized CBOR guest request size accepted by the prover and guest (8 MiB).
pub const MAX_GUEST_INPUT_BYTES: usize = 8 * 1024 * 1024;

/// Default per-process maximum concurrent active Groth16 proofs.
pub const DEFAULT_MAX_CONCURRENT_PROOFS: usize = 1;

/// Canonical 4-byte RISC Zero `3.1.0` (`risc0-groth16 3.0.6`) verifier parameters selector
/// (`bytes4(Groth16ReceiptVerifierParameters::default().digest())`).
pub const RISC0_GROTH16_SELECTOR: [u8; 4] = [0xe7, 0x1e, 0x66, 0x20];

/// Pinned deterministic RISC Zero `image_id` of `p2p/crates/common/arkhe-zkvm-guest/elf/arkhe-zkvm-guest.elf`
/// (`3f52c1aa0f23ce1026da5a1b4a0d1e22b964c19ad3f6b8bc760f25c3332369c6`).
///
/// Recomputed on native builds by [`guest_image_id`] and validated in unit tests and CI.
pub const PINNED_GUEST_IMAGE_ID: [u8; 32] = [
    0x3f, 0x52, 0xc1, 0xaa, 0x0f, 0x23, 0xce, 0x10, 0x26, 0xda, 0x5a, 0x1b, 0x4a, 0x0d, 0x1e, 0x22,
    0xb9, 0x64, 0xc1, 0x9a, 0xd3, 0xf6, 0xb8, 0xbc, 0x76, 0x0f, 0x25, 0xc3, 0x33, 0x23, 0x69, 0xc6,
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
}

impl ProverConfig {
    /// Creates a local Groth16 prover configuration with concurrency limit `1`.
    pub fn local() -> Self {
        Self {
            backend: ProverBackend::Local {
                segment_limit_po2: Some(20),
            },
            max_concurrent_proofs: DEFAULT_MAX_CONCURRENT_PROOFS,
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
        }
    }

    /// Overrides the per-process maximum concurrent proofs (must be `>= 1`).
    pub fn with_max_concurrent_proofs(mut self, max_concurrent_proofs: usize) -> Self {
        self.max_concurrent_proofs = max_concurrent_proofs.max(1);
        self
    }

    /// Loads configuration from standard service environment variables:
    /// - `ARKHE_ZKVM_PROVER_BACKEND`: `"local"` (default) or `"bonsai"`
    /// - `ARKHE_ZKVM_MAX_CONCURRENT_PROOFS`: positive integer (default `1`)
    /// - `ARKHE_ZKVM_SEGMENT_LIMIT_PO2`: optional u32 for local backend
    /// - `BONSAI_API_URL`, `BONSAI_API_KEY`, `BONSAI_POLL_INTERVAL_MS`, `BONSAI_TIMEOUT_SECS`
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

        Ok(Self {
            backend,
            max_concurrent_proofs,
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

    /// Runs fast local pre-flight validation without invoking the zkVM prover.
    pub fn preflight(&self, request: &GuestRequest) -> Result<Vec<u8>, ProverError> {
        Ok(execute_guest_request(request)?)
    }

    /// Executes the embedded RISC-V guest inside the local RISC Zero executor (without Groth16
    /// shrink-wrapping) and returns the committed ABI-encoded journal bytes.
    #[cfg(all(feature = "local-prover", not(target_arch = "wasm32")))]
    pub async fn execute_in_zkvm(&self, request: GuestRequest) -> Result<Vec<u8>, ProverError> {
        let expected_public_values = self.preflight(&request)?;
        let input_frame = encode_guest_input_frame(&request)?;
        let _permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ProverError::ConcurrencyLimiterClosed)?;

        local::execute_in_zkvm(input_frame, expected_public_values).await
    }

    /// Runs pre-flight validation, acquires the per-process concurrency semaphore, and generates
    /// a real RISC Zero `3.1.0` BN254 Groth16 proof via the configured backend.
    pub async fn prove(&self, request: GuestRequest) -> Result<ProofOutput, ProverError> {
        // 1. Fast-fail pre-flight check before acquiring semaphore or spawning proving cycles.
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
                        expected_public_values,
                        *segment_limit_po2,
                    )
                    .await
                }
                #[cfg(not(all(feature = "local-prover", not(target_arch = "wasm32"))))]
                {
                    let _ = (input_frame, expected_public_values, segment_limit_po2);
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
                        input_frame,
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
