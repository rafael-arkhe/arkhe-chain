//! Background RISC Zero Groth16 BFT quorum proving for `governance-sidecar`.

use arkhe_zkvm_prover::{
    BftQuorumInput, EmbeddedZkvmProver, ProofOutput, ProverConfig, ProverError,
};
use tokio::task::JoinHandle;

/// Builds an embedded prover handle configured from environment variables.
pub fn prover_from_env() -> Result<EmbeddedZkvmProver, ProverError> {
    EmbeddedZkvmProver::new(ProverConfig::from_env()?)
}

/// Spawns a background Tokio task to prove an OpenCLAW BFT `QuorumCertificate`.
pub fn spawn_bft_quorum_proof_task(
    prover: EmbeddedZkvmProver,
    input: BftQuorumInput,
) -> JoinHandle<Result<ProofOutput, ProverError>> {
    tokio::spawn(async move { prover.prove_bft_quorum(input).await })
}
