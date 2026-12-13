//! Background RISC Zero Groth16 settlement proving for `hyperspace-node`.

use arkhe_hyperspace_sdk::payment::StreamingSettlement;
use arkhe_zkvm_prover::{
    hash_blake3, EmbeddedZkvmProver, ProofOutput, ProverConfig, ProverError, SettlementBatchInput,
    SettlementVoucher,
};
use tokio::task::JoinHandle;

/// Builds an embedded prover handle configured from environment variables.
pub fn prover_from_env() -> Result<EmbeddedZkvmProver, ProverError> {
    EmbeddedZkvmProver::new(ProverConfig::from_env()?)
}

/// Converts a slice of `arkhe-hyperspace-sdk` ML-DSA-65 `StreamingSettlement` vouchers into
/// a `SettlementBatchInput` suitable for `arkhe-zkvm-prover`.
pub fn settlement_batch_from_sdk(
    max_deposit: u64,
    vouchers: &[StreamingSettlement],
) -> Option<SettlementBatchInput> {
    let first = vouchers.first()?;
    let sender_pubkey = first.sender_pubkey.key_bytes.clone();
    let expected_sender_pubkey_hash = hash_blake3(&sender_pubkey);
    let converted = vouchers
        .iter()
        .map(|s| SettlementVoucher {
            chain_id: s.chain_id,
            verifying_contract: s.verifying_contract,
            channel_id: *s.channel_id.as_bytes(),
            cumulative_amount: s.cumulative_amount,
            nonce: s.nonce,
            settlement_digest: *s.settlement_digest.as_bytes(),
            signature: s.signature.sig_bytes.clone(),
        })
        .collect();

    Some(SettlementBatchInput {
        chain_id: first.chain_id,
        verifying_contract: first.verifying_contract,
        channel_id: *first.channel_id.as_bytes(),
        sender_pubkey,
        expected_sender_pubkey_hash,
        max_deposit,
        vouchers: converted,
    })
}

/// Spawns a background Tokio task to prove a `SettlementBatchInput` via `EmbeddedZkvmProver`.
pub fn spawn_settlement_proof_task(
    prover: EmbeddedZkvmProver,
    batch: SettlementBatchInput,
) -> JoinHandle<Result<ProofOutput, ProverError>> {
    tokio::spawn(async move { prover.prove_settlement_batch(batch).await })
}
