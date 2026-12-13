use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::guest::{
    compute_claim_digest, compute_journal_digest, groth16_selector, guest_image_id,
    guest_program_binary, verify_groth16_artifact,
};
use crate::types::{
    encode_guest_request_frame, GuestRequest, ProofArtifact, ProverError, GROTH16_SEAL_BYTES,
};

/// Asynchronous proving backend producing canonical RISC Zero BN254 Groth16 proof artifacts.
#[async_trait]
pub trait ProverBackend: Send + Sync {
    async fn prove(&self, request: GuestRequest) -> Result<ProofArtifact, ProverError>;
}

/// Local GPU/CPU RISC Zero `3.1.0` Groth16 prover (`disable-dev-mode` enforced).
///
/// Executes the guest ELF and STARK->Groth16 compression inside `tokio::task::spawn_blocking`
/// so synchronous P2P, HTTP, or consensus threads are never blocked.
#[cfg(feature = "local-prover")]
#[derive(Clone, Debug)]
pub struct LocalGroth16Prover {
    pub segment_limit_po2: u32,
}

#[cfg(feature = "local-prover")]
impl Default for LocalGroth16Prover {
    fn default() -> Self {
        Self {
            segment_limit_po2: 20,
        }
    }
}

#[cfg(feature = "local-prover")]
impl LocalGroth16Prover {
    pub fn new(segment_limit_po2: u32) -> Self {
        Self { segment_limit_po2 }
    }
}

#[cfg(feature = "local-prover")]
#[async_trait]
impl ProverBackend for LocalGroth16Prover {
    async fn prove(&self, request: GuestRequest) -> Result<ProofArtifact, ProverError> {
        let frame = encode_guest_request_frame(&request)?;
        let segment_limit_po2 = self.segment_limit_po2;

        tokio::task::spawn_blocking(move || {
            use risc0_zkvm::{default_prover, ExecutorEnv, InnerReceipt, ProverOpts};

            let env = ExecutorEnv::builder()
                .segment_limit_po2(segment_limit_po2)
                .write_slice(&frame)
                .build()
                .map_err(|e| ProverError::ProvingFailed(format!("ExecutorEnv: {e}")))?;

            let prover = default_prover();
            let prove_info = prover
                .prove_with_opts(env, guest_program_binary(), &ProverOpts::groth16())
                .map_err(|e| ProverError::ProvingFailed(e.to_string()))?;

            let receipt = prove_info.receipt;
            let image_id = guest_image_id();
            receipt
                .verify(risc0_zkvm::sha::Digest::from_bytes(image_id))
                .map_err(|e| ProverError::VerificationFailed(e.to_string()))?;

            let groth16_seal = match receipt.inner {
                InnerReceipt::Groth16(g16) => g16.seal,
                other => {
                    return Err(ProverError::ProvingFailed(format!(
                        "esperado recibo Groth16 BN254, obtido {:?}",
                        std::mem::discriminant(&other)
                    )));
                }
            };

            if groth16_seal.len() != 256 {
                return Err(ProverError::ProvingFailed(format!(
                    "selo Groth16 inesperado: {} bytes (esperado 256)",
                    groth16_seal.len()
                )));
            }

            let selector = groth16_selector();
            let mut proof_bytes = Vec::with_capacity(GROTH16_SEAL_BYTES);
            proof_bytes.extend_from_slice(&selector);
            proof_bytes.extend_from_slice(&groth16_seal);

            let public_values = receipt.journal.bytes;
            let artifact = ProofArtifact {
                program_vkey: image_id,
                journal_digest: compute_journal_digest(&public_values),
                claim_digest: compute_claim_digest(image_id, &public_values),
                public_values,
                proof_bytes,
                seal_selector: selector,
            };
            verify_groth16_artifact(&artifact)?;
            Ok(artifact)
        })
        .await
        .map_err(|e| ProverError::ProvingFailed(format!("spawn_blocking falhou: {e}")))?
    }
}

/// Configuration for the remote RISC Zero Bonsai Groth16 proving backend.
#[derive(Clone, Debug)]
pub struct BonsaiConfig {
    pub api_url: String,
    pub api_key: String,
    pub poll_interval: Duration,
    pub timeout: Duration,
}

impl BonsaiConfig {
    pub fn from_env() -> Result<Self, ProverError> {
        let api_url = std::env::var("BONSAI_API_URL")
            .map_err(|_| ProverError::Configuration("BONSAI_API_URL não definido".into()))?;
        let api_key = std::env::var("BONSAI_API_KEY")
            .map_err(|_| ProverError::Configuration("BONSAI_API_KEY não definido".into()))?;
        if api_url.trim().is_empty() || api_key.trim().is_empty() {
            return Err(ProverError::Configuration(
                "BONSAI_API_URL e BONSAI_API_KEY não podem ser vazios".into(),
            ));
        }
        Ok(Self {
            api_url: api_url.trim_end_matches('/').to_string(),
            api_key,
            poll_interval: Duration::from_secs(2),
            timeout: Duration::from_secs(600),
        })
    }
}

#[derive(Deserialize)]
struct BonsaiUploadResponse {
    url: String,
    uuid: String,
}

#[derive(Serialize)]
struct BonsaiCreateSessionRequest {
    img: String,
    input: String,
    assumptions: Vec<String>,
    execute_only: bool,
}

#[derive(Deserialize)]
struct BonsaiCreateSessionResponse {
    uuid: String,
}

#[derive(Serialize)]
struct BonsaiCreateSnarkRequest {
    session_id: String,
}

#[derive(Deserialize)]
struct BonsaiSnarkStatusResponse {
    status: String,
    output: Option<BonsaiSnarkOutput>,
    error_msg: Option<String>,
}

#[derive(Deserialize)]
struct BonsaiSnarkOutput {
    seal: Vec<u8>,
    journal: Vec<u8>,
}

/// Remote RISC Zero Bonsai Groth16 prover backend.
#[derive(Clone)]
pub struct BonsaiProver {
    config: BonsaiConfig,
    http: reqwest::Client,
}

impl BonsaiProver {
    pub fn new(config: BonsaiConfig) -> Result<Self, ProverError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| ProverError::Configuration(e.to_string()))?;
        Ok(Self { config, http })
    }

    async fn ensure_image_uploaded(&self, image_id_hex: &str) -> Result<(), ProverError> {
        let url = format!("{}/images/upload/{}", self.config.api_url, image_id_hex);
        let resp = self
            .http
            .get(&url)
            .header("x-api-key", &self.config.api_key)
            .send()
            .await
            .map_err(|e| ProverError::Bonsai(e.to_string()))?;

        if resp.status().as_u16() == 204 {
            return Ok(());
        }
        if !resp.status().is_success() {
            return Err(ProverError::Bonsai(format!(
                "falha ao consultar upload da imagem Bonsai: HTTP {}",
                resp.status()
            )));
        }
        let upload: BonsaiUploadResponse = resp
            .json()
            .await
            .map_err(|e| ProverError::Bonsai(e.to_string()))?;
        let put_resp = self
            .http
            .put(&upload.url)
            .body(guest_program_binary().to_vec())
            .send()
            .await
            .map_err(|e| ProverError::Bonsai(e.to_string()))?;
        if !put_resp.status().is_success() {
            return Err(ProverError::Bonsai(format!(
                "falha ao enviar ELF para Bonsai: HTTP {}",
                put_resp.status()
            )));
        }
        Ok(())
    }

    async fn upload_input(&self, frame: Vec<u8>) -> Result<String, ProverError> {
        let url = format!("{}/inputs/upload", self.config.api_url);
        let resp = self
            .http
            .get(&url)
            .header("x-api-key", &self.config.api_key)
            .send()
            .await
            .map_err(|e| ProverError::Bonsai(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ProverError::Bonsai(format!(
                "falha ao solicitar URL de entrada Bonsai: HTTP {}",
                resp.status()
            )));
        }
        let upload: BonsaiUploadResponse = resp
            .json()
            .await
            .map_err(|e| ProverError::Bonsai(e.to_string()))?;
        let put_resp = self
            .http
            .put(&upload.url)
            .body(frame)
            .send()
            .await
            .map_err(|e| ProverError::Bonsai(e.to_string()))?;
        if !put_resp.status().is_success() {
            return Err(ProverError::Bonsai(format!(
                "falha ao enviar entrada CBOR para Bonsai: HTTP {}",
                put_resp.status()
            )));
        }
        Ok(upload.uuid)
    }
}

#[async_trait]
impl ProverBackend for BonsaiProver {
    async fn prove(&self, request: GuestRequest) -> Result<ProofArtifact, ProverError> {
        let frame = encode_guest_request_frame(&request)?;
        let image_id = guest_image_id();
        let image_id_hex = hex::encode(image_id);

        self.ensure_image_uploaded(&image_id_hex).await?;
        let input_id = self.upload_input(frame).await?;

        let session_resp = self
            .http
            .post(format!("{}/sessions/create", self.config.api_url))
            .header("x-api-key", &self.config.api_key)
            .json(&BonsaiCreateSessionRequest {
                img: image_id_hex,
                input: input_id,
                assumptions: Vec::new(),
                execute_only: false,
            })
            .send()
            .await
            .map_err(|e| ProverError::Bonsai(e.to_string()))?;
        if !session_resp.status().is_success() {
            return Err(ProverError::Bonsai(format!(
                "falha ao criar sessão Bonsai: HTTP {}",
                session_resp.status()
            )));
        }
        let session: BonsaiCreateSessionResponse = session_resp
            .json()
            .await
            .map_err(|e| ProverError::Bonsai(e.to_string()))?;

        let snark_resp = self
            .http
            .post(format!("{}/snark/create", self.config.api_url))
            .header("x-api-key", &self.config.api_key)
            .json(&BonsaiCreateSnarkRequest {
                session_id: session.uuid,
            })
            .send()
            .await
            .map_err(|e| ProverError::Bonsai(e.to_string()))?;
        if !snark_resp.status().is_success() {
            return Err(ProverError::Bonsai(format!(
                "falha ao iniciar SNARK Groth16 no Bonsai: HTTP {}",
                snark_resp.status()
            )));
        }
        let snark: BonsaiCreateSessionResponse = snark_resp
            .json()
            .await
            .map_err(|e| ProverError::Bonsai(e.to_string()))?;

        let deadline = tokio::time::Instant::now() + self.config.timeout;
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(ProverError::Bonsai(
                    "tempo esgotado aguardando SNARK Bonsai".into(),
                ));
            }
            let status_resp = self
                .http
                .get(format!(
                    "{}/snark/status/{}",
                    self.config.api_url, snark.uuid
                ))
                .header("x-api-key", &self.config.api_key)
                .send()
                .await
                .map_err(|e| ProverError::Bonsai(e.to_string()))?;
            if !status_resp.status().is_success() {
                return Err(ProverError::Bonsai(format!(
                    "falha ao consultar status SNARK Bonsai: HTTP {}",
                    status_resp.status()
                )));
            }
            let status: BonsaiSnarkStatusResponse = status_resp
                .json()
                .await
                .map_err(|e| ProverError::Bonsai(e.to_string()))?;

            match status.status.as_str() {
                "SUCCEEDED" => {
                    let output = status.output.ok_or_else(|| {
                        ProverError::Bonsai("Bonsai retornou SUCCEEDED sem payload SNARK".into())
                    })?;
                    let selector = groth16_selector();
                    let proof_bytes = if output.seal.len() == 256 {
                        let mut full = Vec::with_capacity(GROTH16_SEAL_BYTES);
                        full.extend_from_slice(&selector);
                        full.extend_from_slice(&output.seal);
                        full
                    } else {
                        output.seal
                    };
                    let public_values = output.journal;
                    let artifact = ProofArtifact {
                        program_vkey: image_id,
                        journal_digest: compute_journal_digest(&public_values),
                        claim_digest: compute_claim_digest(image_id, &public_values),
                        public_values,
                        proof_bytes,
                        seal_selector: selector,
                    };
                    verify_groth16_artifact(&artifact)?;
                    return Ok(artifact);
                }
                "FAILED" | "TIMED_OUT" | "ABORTED" => {
                    return Err(ProverError::Bonsai(format!(
                        "SNARK Bonsai falhou ({}): {}",
                        status.status,
                        status.error_msg.unwrap_or_default()
                    )));
                }
                _ => {
                    tokio::time::sleep(self.config.poll_interval).await;
                }
            }
        }
    }
}
