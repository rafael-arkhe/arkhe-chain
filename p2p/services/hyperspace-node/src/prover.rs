use arkhe_hyperspace_sdk::{PaymentChannel, StreamingSettlement};
use thiserror::Error;
use zkvm_prover::{
    GuestRequest, ProofArtifact, ProverClientError, SettlementBatchInput, SettlementVoucher,
    ZkvmProverClient,
};

#[derive(Error, Debug)]
pub enum SettlementProverError {
    #[error("Lote de liquidação vazio")]
    EmptyBatch,
    #[error("Erro do cliente zkvm-prover: {0}")]
    Client(#[from] ProverClientError),
}

/// Asynchronous bridge connecting `hyperspace-node` ML-DSA-65 streaming payment channels
/// to the dedicated `zkvm-prover` service without blocking synchronous P2P or consensus handlers.
#[derive(Clone, Debug)]
pub struct SettlementProverBridge {
    client: ZkvmProverClient,
}

impl SettlementProverBridge {
    pub fn new(prover_base_url: impl Into<String>) -> Self {
        Self {
            client: ZkvmProverClient::new(prover_base_url),
        }
    }

    pub fn from_client(client: ZkvmProverClient) -> Self {
        Self { client }
    }

    /// Converts a `PaymentChannel` and one or more `v2`-signed `StreamingSettlement` vouchers
    /// into a `SettlementBatchInput` matching `arkhe-zkvm-guest`.
    pub fn build_settlement_batch_input(
        channel: &PaymentChannel,
        vouchers: &[StreamingSettlement],
    ) -> Result<SettlementBatchInput, SettlementProverError> {
        if vouchers.is_empty() {
            return Err(SettlementProverError::EmptyBatch);
        }
        let sender_pubkey = channel.sender_pubkey.key_bytes.clone();
        let expected_sender_pubkey_hash = *arkhe_core::hash_blake3(&sender_pubkey).as_bytes();
        let guest_vouchers = vouchers
            .iter()
            .map(|v| SettlementVoucher {
                chain_id: v.chain_id,
                verifying_contract: v.verifying_contract,
                channel_id: *v.channel_id.as_bytes(),
                cumulative_amount: v.cumulative_amount,
                nonce: v.nonce,
                settlement_digest: *v.settlement_digest.as_bytes(),
                signature: v.signature.sig_bytes.clone(),
            })
            .collect();

        Ok(SettlementBatchInput {
            chain_id: channel.chain_id,
            verifying_contract: channel.verifying_contract,
            channel_id: *channel.channel_id.as_bytes(),
            sender_pubkey,
            expected_sender_pubkey_hash,
            max_deposit: channel.total_deposit,
            vouchers: guest_vouchers,
        })
    }

    /// Non-blocking submission of a `SettlementBatch` proving job; returns immediately with `job_id`.
    pub async fn enqueue_settlement_batch(
        &self,
        channel: &PaymentChannel,
        vouchers: &[StreamingSettlement],
    ) -> Result<String, SettlementProverError> {
        let input = Self::build_settlement_batch_input(channel, vouchers)?;
        Ok(self
            .client
            .submit_request(&GuestRequest::SettlementBatch(input))
            .await?)
    }

    /// Submits a `SettlementBatch` job asynchronously and awaits `(program_vkey, public_values, proof_bytes)`.
    pub async fn prove_settlement_batch(
        &self,
        channel: &PaymentChannel,
        vouchers: &[StreamingSettlement],
    ) -> Result<ProofArtifact, SettlementProverError> {
        let input = Self::build_settlement_batch_input(channel, vouchers)?;
        Ok(self.client.prove_settlement_batch(input).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_crypto::MlDsa65KeyPair;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use zkvm_prover::{
        groth16_selector, guest_image_id, spawn_prover_server, BoundedProverQueue, ProverBackend,
        ProverError, ProverQueueConfig, GROTH16_SEAL_BYTES,
    };

    struct TestSettlementBackend;

    #[async_trait::async_trait]
    impl ProverBackend for TestSettlementBackend {
        async fn prove(&self, request: GuestRequest) -> Result<ProofArtifact, ProverError> {
            let GuestRequest::SettlementBatch(batch) = request else {
                return Err(ProverError::ProvingFailed(
                    "expected SettlementBatch".into(),
                ));
            };
            let last = batch
                .vouchers
                .last()
                .ok_or_else(|| ProverError::ProvingFailed("empty batch".into()))?;
            let mut public_values = Vec::with_capacity(192);
            let mut w = [0u8; 32];
            w[24..32].copy_from_slice(&batch.chain_id.to_be_bytes());
            public_values.extend_from_slice(&w);
            let mut addr = [0u8; 32];
            addr[12..32].copy_from_slice(&batch.verifying_contract);
            public_values.extend_from_slice(&addr);
            public_values.extend_from_slice(&batch.channel_id);
            public_values.extend_from_slice(&batch.expected_sender_pubkey_hash);
            let mut amt = [0u8; 32];
            amt[24..32].copy_from_slice(&last.cumulative_amount.to_be_bytes());
            public_values.extend_from_slice(&amt);
            let mut nonce = [0u8; 32];
            nonce[24..32].copy_from_slice(&last.nonce.to_be_bytes());
            public_values.extend_from_slice(&nonce);

            let selector = groth16_selector();
            let mut proof_bytes = Vec::with_capacity(GROTH16_SEAL_BYTES);
            proof_bytes.extend_from_slice(&selector);
            proof_bytes.extend_from_slice(&[0x11u8; 256]);
            Ok(ProofArtifact {
                program_vkey: guest_image_id(),
                public_values,
                proof_bytes,
                journal_digest: [0u8; 32],
                claim_digest: [0u8; 32],
                seal_selector: selector,
            })
        }
    }

    #[tokio::test]
    async fn hyperspace_settlement_prover_bridge_submits_and_receives_proof_payload() {
        let queue = BoundedProverQueue::spawn(
            Arc::new(TestSettlementBackend),
            ProverQueueConfig::default(),
        );
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (bound_addr, handle) = spawn_prover_server(addr, queue).await.unwrap();

        let kp = MlDsa65KeyPair::generate();
        let mut chan = PaymentChannel::new_with_domain(
            "alice".into(),
            kp.public.clone(),
            "bob".into(),
            1000,
            31337,
            [0x42u8; 20],
        );
        let v1 = chan.stream_payment(200, &kp).unwrap();
        let v2 = chan.stream_payment(350, &kp).unwrap();

        let client = ZkvmProverClient::with_timeouts(
            format!("http://{bound_addr}"),
            Duration::from_millis(10),
            Duration::from_secs(5),
        );
        let bridge = SettlementProverBridge::from_client(client);
        let artifact = bridge
            .prove_settlement_batch(&chan, &[v1, v2])
            .await
            .unwrap();

        assert_eq!(artifact.program_vkey, guest_image_id());
        assert_eq!(artifact.public_values.len(), 192);
        assert_eq!(artifact.proof_bytes.len(), GROTH16_SEAL_BYTES);
        assert_eq!(&artifact.proof_bytes[..4], &groth16_selector());

        handle.abort();
    }
}
