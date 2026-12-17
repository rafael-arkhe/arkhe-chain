use arkhe_hyperspace_sdk::StreamingSettlement;
use arkhe_inference_router::{ProvenanceRoute, RoutedInferenceEnvelope, VerifiedProofArtifact};
use arkhe_openclaw::{QuorumCertificate, ValidatorSet};

use crate::types::{
    zkml_public_inputs_commitment, BftQuorumInput, GuestBftVote, GuestProvenanceRoute,
    GuestQuorumCertificate, GuestValidatorSet, InferenceClaimInput, SettlementBatchInput,
    SettlementVoucher, TdxQuoteCollateralInput, ZkmlVerificationInput,
};
use crate::Sp1ProverError;

/// Constrói um [`SettlementBatchInput`] para o guest SP1 a partir de vouchers
/// [`StreamingSettlement`] emitidos pelo `arkhe-hyperspace-sdk`.
pub fn settlement_batch_from_sdk(
    max_deposit: u64,
    vouchers: &[StreamingSettlement],
) -> Result<SettlementBatchInput, Sp1ProverError> {
    let first = vouchers
        .first()
        .ok_or(Sp1ProverError::EmptySettlementBatch)?;
    let sender_pubkey = first.sender_pubkey.key_bytes.clone();
    let expected_sender_pubkey_hash = *blake3::hash(&sender_pubkey).as_bytes();

    let mut guest_vouchers = Vec::with_capacity(vouchers.len());
    for voucher in vouchers {
        if voucher.chain_id != first.chain_id
            || voucher.verifying_contract != first.verifying_contract
            || voucher.channel_id != first.channel_id
            || voucher.sender_pubkey != first.sender_pubkey
        {
            return Err(Sp1ProverError::InconsistentSettlementBatch);
        }
        guest_vouchers.push(SettlementVoucher {
            chain_id: voucher.chain_id,
            verifying_contract: voucher.verifying_contract,
            channel_id: *voucher.channel_id.as_bytes(),
            cumulative_amount: voucher.cumulative_amount,
            nonce: voucher.nonce,
            settlement_digest: *voucher.settlement_digest.as_bytes(),
            signature: voucher.signature.sig_bytes.clone(),
        });
    }

    Ok(SettlementBatchInput {
        chain_id: first.chain_id,
        verifying_contract: first.verifying_contract,
        channel_id: *first.channel_id.as_bytes(),
        sender_pubkey,
        expected_sender_pubkey_hash,
        max_deposit,
        vouchers: guest_vouchers,
    })
}

/// Constrói um [`BftQuorumInput`] para o guest SP1 a partir de um [`ValidatorSet`]
/// e de um [`QuorumCertificate`] do `arkhe-openclaw`.
pub fn bft_quorum_from_openclaw(
    evm_chain_id: u64,
    governance_contract: [u8; 20],
    validator_set: &ValidatorSet,
    certificate: &QuorumCertificate,
) -> BftQuorumInput {
    let validator_set_hash = *validator_set.validator_set_hash().as_bytes();
    let guest_vs = GuestValidatorSet {
        chain_id: validator_set.chain_id().to_string(),
        epoch: validator_set.epoch(),
        byzantine_nodes: validator_set.byzantine_nodes(),
        validators: validator_set.validators().clone(),
        validator_set_hash,
    };

    let votes = certificate
        .votes
        .iter()
        .map(|vote| GuestBftVote {
            chain_id: vote.chain_id.clone(),
            epoch: vote.epoch,
            validator_set_hash: *vote.validator_set_hash.as_bytes(),
            voter_id: vote.voter_id.clone(),
            proposal_id: *vote.proposal_id.as_bytes(),
            approve: vote.approve,
            round: vote.round,
            signature: vote.signature.clone(),
        })
        .collect();

    let guest_cert = GuestQuorumCertificate {
        chain_id: certificate.chain_id.clone(),
        epoch: certificate.epoch,
        validator_set_hash: *certificate.validator_set_hash.as_bytes(),
        proposal_id: *certificate.proposal_id.as_bytes(),
        round: certificate.round,
        approve: certificate.approve,
        votes,
        certificate_hash: *certificate.certificate_hash.as_bytes(),
    };

    BftQuorumInput {
        evm_chain_id,
        governance_contract,
        expected_validator_set_hash: validator_set_hash,
        expected_epoch: validator_set.epoch(),
        validator_set: guest_vs,
        certificate: guest_cert,
    }
}

/// Constrói um [`InferenceClaimInput`] para o guest SP1 a partir de um
/// [`RoutedInferenceEnvelope`] já validado pelo `SemanticInferenceRouter`.
pub fn inference_claim_from_envelope(
    chain_id: u64,
    verifying_contract: [u8; 20],
    envelope: &RoutedInferenceEnvelope,
    model_weights_cid: &str,
) -> Result<InferenceClaimInput, Sp1ProverError> {
    let model_weights_cid_hash = *blake3::hash(model_weights_cid.as_bytes()).as_bytes();
    let inference_root = *envelope.inference_root.as_bytes();

    match (&envelope.route, &envelope.proof) {
        (ProvenanceRoute::AfirDefault, VerifiedProofArtifact::Afir(receipt)) => {
            let evidence = receipt.signature.sig_bytes.clone();
            let proof_digest = *blake3::hash(&evidence).as_bytes();
            Ok(InferenceClaimInput {
                chain_id,
                verifying_contract,
                inference_root,
                model_weights_cid_hash,
                provenance_route: GuestProvenanceRoute::AfirDefault,
                proof_digest,
                measurement_digest: [0u8; 32],
                prover_pubkey: receipt.signer_public_key.key_bytes.clone(),
                signature_or_evidence: evidence,
                tdx_collateral: None,
                zkml_input: None,
            })
        }
        (ProvenanceRoute::TeeAccelerated, VerifiedProofArtifact::Tee(_)) => {
            // VerifiedTeeAttestation contém apenas `quote_digest` (não a cotação DCAP completa nem o colateral).
            // Falha fechada: utilize `inference_claim_from_tdx_quote` com a cotação DCAP v4 completa e colateral.
            Err(Sp1ProverError::MissingTdxQuoteCollateral)
        }
        (ProvenanceRoute::ZkmlCertified, VerifiedProofArtifact::Zkml(_))
        | (ProvenanceRoute::DualTeeZkml, VerifiedProofArtifact::DualTeeZkml { .. }) => {
            // ZkmlProof não carrega a chave de verificação fixada nem o compromisso vinculado à cadeia.
            // Falha fechada: utilize `inference_claim_from_zkml_proof` com VK e entradas públicas vinculadas.
            Err(Sp1ProverError::MissingZkmlVerifyingKey)
        }
        _ => Err(Sp1ProverError::UnsupportedInferenceRoute),
    }
}

/// Constrói um [`InferenceClaimInput`] para a rota `TeeAccelerated` empacotando a cotação
/// Intel TDX DCAP completa e o colateral estruturado (nunca apenas o digest da cotação).
#[allow(clippy::too_many_arguments)]
pub fn inference_claim_from_tdx_quote(
    chain_id: u64,
    verifying_contract: [u8; 20],
    inference_root: [u8; 32],
    model_weights_cid: &str,
    measurement_digest: [u8; 32],
    prover_pubkey: Vec<u8>,
    raw_dcap_quote: Vec<u8>,
    collateral: TdxQuoteCollateralInput,
) -> Result<InferenceClaimInput, Sp1ProverError> {
    if raw_dcap_quote.is_empty() {
        return Err(Sp1ProverError::MissingTdxQuoteCollateral);
    }
    let model_weights_cid_hash = *blake3::hash(model_weights_cid.as_bytes()).as_bytes();
    let proof_digest = *blake3::hash(&raw_dcap_quote).as_bytes();
    Ok(InferenceClaimInput {
        chain_id,
        verifying_contract,
        inference_root,
        model_weights_cid_hash,
        provenance_route: GuestProvenanceRoute::TeeAccelerated,
        proof_digest,
        measurement_digest,
        prover_pubkey,
        signature_or_evidence: raw_dcap_quote,
        tdx_collateral: Some(collateral),
        zkml_input: None,
    })
}

/// Constrói um [`InferenceClaimInput`] para a rota `ZkmlCertified` empacotando a prova ZKML
/// completa, a chave de verificação fixada e o compromisso das entradas públicas vinculado a
/// `(chain_id, verifying_contract, inference_root, model_weights_cid_hash)`.
#[allow(clippy::too_many_arguments)]
pub fn inference_claim_from_zkml_proof(
    chain_id: u64,
    verifying_contract: [u8; 20],
    inference_root: [u8; 32],
    model_weights_cid: &str,
    prover_pubkey: Vec<u8>,
    proof_system: impl Into<String>,
    verifying_key_bytes: Vec<u8>,
    proof_bytes: Vec<u8>,
) -> Result<InferenceClaimInput, Sp1ProverError> {
    if verifying_key_bytes.is_empty() || proof_bytes.is_empty() {
        return Err(Sp1ProverError::MissingZkmlVerifyingKey);
    }
    let model_weights_cid_hash = *blake3::hash(model_weights_cid.as_bytes()).as_bytes();
    let proof_digest = *blake3::hash(&proof_bytes).as_bytes();
    let verifying_key_digest = *blake3::hash(&verifying_key_bytes).as_bytes();
    let public_inputs_commitment = zkml_public_inputs_commitment(
        chain_id,
        &verifying_contract,
        &inference_root,
        &model_weights_cid_hash,
    );
    Ok(InferenceClaimInput {
        chain_id,
        verifying_contract,
        inference_root,
        model_weights_cid_hash,
        provenance_route: GuestProvenanceRoute::ZkmlCertified,
        proof_digest,
        measurement_digest: [0u8; 32],
        prover_pubkey,
        signature_or_evidence: proof_bytes,
        tdx_collateral: None,
        zkml_input: Some(ZkmlVerificationInput {
            proof_system: proof_system.into(),
            verifying_key_digest,
            verifying_key_bytes,
            public_inputs_commitment,
        }),
    })
}
