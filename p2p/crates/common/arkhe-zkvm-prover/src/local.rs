use crate::{
    encode_canonical_risc0_seal, guest_image_id, guest_program_binary, sha256_bytes,
    verify_journal_header, ProofOutput, ProverError,
};
use risc0_zkvm::{Digest, Executor, ExecutorEnv, InnerReceipt, LocalProver, Prover, ProverOpts};

/// Executes the embedded RISC-V guest ELF inside the local RISC Zero executor without Groth16
/// shrink-wrapping. Used by tests and diagnostics to verify guest execution deterministically.
pub(crate) async fn execute_in_zkvm(
    input_frame: Vec<u8>,
    expected_workload_id: [u8; 32],
    expected_public_values: Vec<u8>,
) -> Result<Vec<u8>, ProverError> {
    tokio::task::spawn_blocking(move || {
        let env = ExecutorEnv::builder()
            .write_slice(&input_frame)
            .build()
            .map_err(|e| ProverError::ProvingFailed(format!("ExecutorEnv: {e}")))?;

        let session = LocalProver::new("arkhe-p2p-zkvm-executor")
            .execute(env, guest_program_binary())
            .map_err(|e| ProverError::ProvingFailed(format!("execução zkVM falhou: {e}")))?;

        let journal_bytes = session.journal.bytes;
        verify_journal_header(&journal_bytes, expected_workload_id)?;
        if journal_bytes != expected_public_values {
            return Err(ProverError::JournalMismatch);
        }
        Ok(journal_bytes)
    })
    .await
    .map_err(|e| ProverError::TaskJoin(e.to_string()))?
}

/// Runs local RISC Zero `3.1.0` BN254 Groth16 proving on a blocking worker thread.
///
/// Compiled with `risc0-zkvm`'s `disable-dev-mode` feature so fake receipts are unconditionally
/// rejected.
pub(crate) async fn prove_local_groth16(
    input_frame: Vec<u8>,
    expected_workload_id: [u8; 32],
    expected_public_values: Vec<u8>,
    segment_limit_po2: Option<u32>,
) -> Result<ProofOutput, ProverError> {
    tokio::task::spawn_blocking(move || {
        let mut env_builder = ExecutorEnv::builder();
        if let Some(po2) = segment_limit_po2 {
            env_builder.segment_limit_po2(po2);
        }
        let env = env_builder
            .write_slice(&input_frame)
            .build()
            .map_err(|e| ProverError::ProvingFailed(format!("ExecutorEnv: {e}")))?;

        let prover = LocalProver::new("arkhe-p2p-zkvm-prover");
        let prove_info = prover
            .prove_with_opts(env, guest_program_binary(), &ProverOpts::groth16())
            .map_err(|e| ProverError::ProvingFailed(format!("LocalProver Groth16: {e}")))?;

        let receipt = prove_info.receipt;
        let image_id = guest_image_id();
        let image_id_digest = Digest::from_bytes(image_id);

        receipt
            .verify(image_id_digest)
            .map_err(|e| ProverError::ReceiptVerificationFailed(e.to_string()))?;

        let groth16 = match &receipt.inner {
            InnerReceipt::Groth16(g) => g,
            InnerReceipt::Fake(_) => {
                return Err(ProverError::ReceiptVerificationFailed(
                    "recibos fake são rejeitados incondicionalmente".into(),
                ));
            }
            _ => {
                return Err(ProverError::ReceiptVerificationFailed(
                    "recibo retornado não é BN254 Groth16".into(),
                ));
            }
        };

        let public_values = receipt.journal.bytes;
        verify_journal_header(&public_values, expected_workload_id)?;
        if public_values != expected_public_values {
            return Err(ProverError::JournalMismatch);
        }

        let raw_seal = groth16.seal.clone();
        if raw_seal.len() != 256 {
            return Err(ProverError::ReceiptVerificationFailed(format!(
                "tamanho inesperado do selo Groth16: {} bytes (esperado 256)",
                raw_seal.len()
            )));
        }

        let mut selector = [0u8; 4];
        selector.copy_from_slice(&groth16.verifier_parameters.as_bytes()[..4]);
        let proof_bytes = encode_canonical_risc0_seal(selector, &raw_seal);
        let journal_digest = sha256_bytes(&public_values);

        Ok(ProofOutput {
            image_id,
            public_values,
            proof_bytes,
            raw_seal,
            journal_digest,
        })
    })
    .await
    .map_err(|e| ProverError::TaskJoin(e.to_string()))?
}
