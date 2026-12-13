use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{mpsc, RwLock, Semaphore};
use uuid::Uuid;

use crate::prover::ProverBackend;
use crate::types::{
    encode_guest_request_frame, GuestRequest, JobStatusResponse, ProofArtifact, ProverError,
    ProverJobState,
};

#[derive(Clone, Debug)]
pub struct ProverQueueConfig {
    /// Maximum number of pending proof requests allowed in the bounded queue.
    pub queue_capacity: usize,
    /// Maximum number of concurrent Groth16 proving jobs running simultaneously.
    pub max_concurrent_jobs: usize,
}

impl Default for ProverQueueConfig {
    fn default() -> Self {
        Self {
            queue_capacity: 64,
            max_concurrent_jobs: 2,
        }
    }
}

struct QueuedJob {
    job_id: String,
    request: GuestRequest,
}

#[derive(Clone, Debug)]
struct JobRecord {
    state: ProverJobState,
    artifact: Option<ProofArtifact>,
    error: Option<String>,
}

/// Bounded asynchronous proving queue isolating heavy Groth16 proving from request handlers.
#[derive(Clone)]
pub struct BoundedProverQueue {
    tx: mpsc::Sender<QueuedJob>,
    jobs: Arc<RwLock<HashMap<String, JobRecord>>>,
    queue_capacity: usize,
}

impl BoundedProverQueue {
    pub fn spawn(backend: Arc<dyn ProverBackend>, config: ProverQueueConfig) -> Self {
        let queue_capacity = config.queue_capacity.max(1);
        let max_concurrent_jobs = config.max_concurrent_jobs.max(1);
        let (tx, mut rx) = mpsc::channel::<QueuedJob>(queue_capacity);
        let jobs: Arc<RwLock<HashMap<String, JobRecord>>> = Arc::new(RwLock::new(HashMap::new()));
        let semaphore = Arc::new(Semaphore::new(max_concurrent_jobs));

        let jobs_worker = Arc::clone(&jobs);
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                let permit = match Arc::clone(&semaphore).acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                let backend = Arc::clone(&backend);
                let jobs = Arc::clone(&jobs_worker);
                tokio::spawn(async move {
                    let _permit = permit;
                    {
                        let mut map = jobs.write().await;
                        if let Some(rec) = map.get_mut(&job.job_id) {
                            rec.state = ProverJobState::Proving;
                        }
                    }
                    let outcome = backend.prove(job.request).await;
                    let mut map = jobs.write().await;
                    if let Some(rec) = map.get_mut(&job.job_id) {
                        match outcome {
                            Ok(artifact) => {
                                rec.state = ProverJobState::Completed;
                                rec.artifact = Some(artifact);
                                rec.error = None;
                            }
                            Err(err) => {
                                rec.state = ProverJobState::Failed;
                                rec.artifact = None;
                                rec.error = Some(err.to_string());
                            }
                        }
                    }
                });
            }
        });

        Self {
            tx,
            jobs,
            queue_capacity,
        }
    }

    /// Validates frame bounds and enqueues a proving job without blocking on proof generation.
    pub async fn submit(&self, request: GuestRequest) -> Result<String, ProverError> {
        // Pre-flight size-cap and CBOR serialization validation before occupying queue capacity.
        let _ = encode_guest_request_frame(&request)?;

        let job_id = Uuid::new_v4().to_string();
        {
            let mut map = self.jobs.write().await;
            map.insert(
                job_id.clone(),
                JobRecord {
                    state: ProverJobState::Queued,
                    artifact: None,
                    error: None,
                },
            );
        }

        if self
            .tx
            .try_send(QueuedJob {
                job_id: job_id.clone(),
                request,
            })
            .is_err()
        {
            let mut map = self.jobs.write().await;
            map.remove(&job_id);
            return Err(ProverError::QueueFull);
        }

        Ok(job_id)
    }

    pub async fn status(&self, job_id: &str) -> Option<JobStatusResponse> {
        let map = self.jobs.read().await;
        map.get(job_id).map(|rec| JobStatusResponse {
            job_id: job_id.to_string(),
            state: rec.state,
            artifact: rec.artifact.clone(),
            error: rec.error.clone(),
        })
    }

    pub fn queue_capacity(&self) -> usize {
        self.queue_capacity
    }

    pub fn pending_slots_available(&self) -> usize {
        self.tx.capacity()
    }
}
