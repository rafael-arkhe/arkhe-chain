use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::backend::Sp1Groth16Backend;
use crate::types::{GuestRequest, Sp1Groth16Proof};
use crate::Sp1ProverError;

/// Identificador monotônico de um job de prova SP1 submetido em segundo plano.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sp1ProofJobId(pub u64);

struct ProverJob {
    job_id: Sp1ProofJobId,
    request: GuestRequest,
    reply: oneshot::Sender<Result<Sp1Groth16Proof, Sp1ProverError>>,
}

/// Handle clonável e leve para despachar jobs assíncronos de prova SP1 BN254 Groth16
/// a partir de `hyperspace-node`, `governance-sidecar` e `omninode`.
#[derive(Clone)]
pub struct Sp1ProverHandle {
    tx: mpsc::Sender<ProverJob>,
    next_id: Arc<AtomicU64>,
    program_vkey: [u8; 32],
}

impl Sp1ProverHandle {
    /// Retorna o `programVKey` associado ao worker em segundo plano.
    pub fn program_vkey(&self) -> [u8; 32] {
        self.program_vkey
    }

    /// Enfileira uma [`GuestRequest`] em segundo plano sem bloquear o chamador,
    /// retornando o identificador do job e o canal `oneshot` para coleta assíncrona.
    pub fn submit_background(
        &self,
        request: GuestRequest,
    ) -> Result<
        (
            Sp1ProofJobId,
            oneshot::Receiver<Result<Sp1Groth16Proof, Sp1ProverError>>,
        ),
        Sp1ProverError,
    > {
        let job_id = Sp1ProofJobId(self.next_id.fetch_add(1, Ordering::Relaxed) + 1);
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ProverJob {
                job_id,
                request,
                reply,
            })
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => Sp1ProverError::QueueFull,
                mpsc::error::TrySendError::Closed(_) => Sp1ProverError::WorkerClosed,
            })?;
        Ok((job_id, rx))
    }

    /// Submete uma [`GuestRequest`] à fila em segundo plano e aguarda a conclusão da prova.
    pub async fn prove(&self, request: GuestRequest) -> Result<Sp1Groth16Proof, Sp1ProverError> {
        let job_id = Sp1ProofJobId(self.next_id.fetch_add(1, Ordering::Relaxed) + 1);
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ProverJob {
                job_id,
                request,
                reply,
            })
            .await
            .map_err(|_| Sp1ProverError::WorkerClosed)?;
        rx.await.map_err(|_| Sp1ProverError::WorkerClosed)?
    }
}

/// Worker assíncrono em segundo plano que consome requisições de prova e executa o backend SP1.
pub struct Sp1ProverWorker;

impl Sp1ProverWorker {
    /// Inicia um worker dedicado no runtime Tokio atual com fila limitada de capacidade `queue_capacity`.
    pub fn spawn(
        backend: Arc<dyn Sp1Groth16Backend>,
        queue_capacity: usize,
    ) -> (Sp1ProverHandle, JoinHandle<()>) {
        let capacity = queue_capacity.max(1);
        let (tx, mut rx) = mpsc::channel::<ProverJob>(capacity);
        let program_vkey = backend.program_vkey();

        let join_handle = tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                let kind = job.request.kind();
                let job_id = job.job_id.0;
                tracing::info!(
                    job_id,
                    request_kind = kind,
                    "Iniciando geração de prova SP1 BN254 Groth16 em segundo plano"
                );
                let result = backend.prove_groth16(job.request).await;
                match &result {
                    Ok(proof) => {
                        tracing::info!(
                            job_id,
                            request_kind = kind,
                            public_values_len = proof.public_values.len(),
                            proof_len = proof.proof_bytes.len(),
                            "Prova SP1 BN254 Groth16 concluída com sucesso"
                        );
                    }
                    Err(err) => {
                        tracing::error!(
                            job_id,
                            request_kind = kind,
                            error = %err,
                            "Falha na geração de prova SP1 BN254 Groth16"
                        );
                    }
                }
                let _ = job.reply.send(result);
            }
        });

        let handle = Sp1ProverHandle {
            tx,
            next_id: Arc::new(AtomicU64::new(0)),
            program_vkey,
        };
        (handle, join_handle)
    }
}
