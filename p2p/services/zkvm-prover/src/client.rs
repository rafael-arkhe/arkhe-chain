use std::time::Duration;

use thiserror::Error;

use crate::types::{
    BftQuorumInput, GuestRequest, InferenceClaimInput, JobStatusResponse, ProofArtifact,
    ProverJobState, SettlementBatchInput, SubmitProofResponse,
};

#[derive(Error, Debug)]
pub enum ProverClientError {
    #[error("Erro HTTP ao comunicar com zkvm-prover: {0}")]
    Http(#[from] reqwest::Error),
    #[error("zkvm-prover rejeitou a requisição (HTTP {status}): {body}")]
    ServerRejected { status: u16, body: String },
    #[error("Trabalho de prova {job_id} falhou no provador: {message}")]
    ProofFailed { job_id: String, message: String },
    #[error("Tempo esgotado aguardando prova para job {job_id}")]
    Timeout { job_id: String },
}

/// Typed asynchronous HTTP client for submitting RISC Zero Groth16 proof jobs to `zkvm-prover`.
#[derive(Clone, Debug)]
pub struct ZkvmProverClient {
    base_url: String,
    http: reqwest::Client,
    poll_interval: Duration,
    timeout: Duration,
}

impl ZkvmProverClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_timeouts(
            base_url,
            Duration::from_millis(250),
            Duration::from_secs(300),
        )
    }

    pub fn with_timeouts(
        base_url: impl Into<String>,
        poll_interval: Duration,
        timeout: Duration,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("reqwest client construction must succeed");
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
            poll_interval,
            timeout,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Enqueues a `GuestRequest` asynchronously and immediately returns the `job_id`.
    pub async fn submit_request(
        &self,
        request: &GuestRequest,
    ) -> Result<String, ProverClientError> {
        let resp = self
            .http
            .post(format!("{}/v1/proofs", self.base_url))
            .json(request)
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(ProverClientError::ServerRejected { status, body });
        }
        let body: SubmitProofResponse = resp.json().await?;
        Ok(body.job_id)
    }

    /// Polls the status of a previously submitted proving job.
    pub async fn poll_job(&self, job_id: &str) -> Result<JobStatusResponse, ProverClientError> {
        let resp = self
            .http
            .get(format!("{}/v1/proofs/{}", self.base_url, job_id))
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(ProverClientError::ServerRejected { status, body });
        }
        Ok(resp.json().await?)
    }

    /// Asynchronously polls `job_id` until completion, failure, or timeout.
    pub async fn wait_for_proof(&self, job_id: &str) -> Result<ProofArtifact, ProverClientError> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            let status = self.poll_job(job_id).await?;
            match status.state {
                ProverJobState::Completed => {
                    return status
                        .artifact
                        .ok_or_else(|| ProverClientError::ProofFailed {
                            job_id: job_id.to_string(),
                            message: "provador completou sem artefato de prova".into(),
                        });
                }
                ProverJobState::Failed => {
                    return Err(ProverClientError::ProofFailed {
                        job_id: job_id.to_string(),
                        message: status
                            .error
                            .unwrap_or_else(|| "erro desconhecido no provador".into()),
                    });
                }
                ProverJobState::Queued | ProverJobState::Proving => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(ProverClientError::Timeout {
                            job_id: job_id.to_string(),
                        });
                    }
                    tokio::time::sleep(self.poll_interval).await;
                }
            }
        }
    }

    /// Submits a `SettlementBatch` job asynchronously and awaits the verified Groth16 proof artifact.
    pub async fn prove_settlement_batch(
        &self,
        input: SettlementBatchInput,
    ) -> Result<ProofArtifact, ProverClientError> {
        let job_id = self
            .submit_request(&GuestRequest::SettlementBatch(input))
            .await?;
        self.wait_for_proof(&job_id).await
    }

    /// Submits a `BftQuorum` job asynchronously and awaits the verified Groth16 proof artifact.
    pub async fn prove_bft_quorum(
        &self,
        input: BftQuorumInput,
    ) -> Result<ProofArtifact, ProverClientError> {
        let job_id = self.submit_request(&GuestRequest::BftQuorum(input)).await?;
        self.wait_for_proof(&job_id).await
    }

    /// Submits an `InferenceClaim` job asynchronously and awaits the verified Groth16 proof artifact.
    pub async fn prove_inference_claim(
        &self,
        input: InferenceClaimInput,
    ) -> Result<ProofArtifact, ProverClientError> {
        let job_id = self
            .submit_request(&GuestRequest::InferenceClaim(input))
            .await?;
        self.wait_for_proof(&job_id).await
    }
}
