//! Empacotamento transparente não confiável de provas de licença SPDX (PCO).
//! O verificador independente do gate avalia SPDX/obrigações; declarações do produtor
//! não possuem autoridade.
use arkhe_core::{formal_proof::*, work::WorkIntent, worker::WorkerExecutionRecord, Digest32};

pub fn propose_output(input: &LicenseInput) -> LicenseOutput {
    LicenseOutput {
        compatible: true,
        sbom_digest: input.sbom_digest(),
        artifact_digest: input.artifact_digest(),
    }
}

pub fn prove_license(
    input: LicenseInput,
    spec: &LicensePolicy,
    policy_digest: Digest32,
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
) -> ProofCarryingOutput {
    ProofCarryingOutput::License(Box::new(LicenseProof {
        checker: "arkhe/spdx23-obligations/v1".into(),
        policy_digest,
        spec_digest: spec.digest(),
        intent_digest: intent.digest(),
        worker_digest: worker.digest(),
        output: propose_output(&input),
        input: Some(input),
        zk_receipt: None,
        tee_receipt: None,
    }))
}

/// Empacota um recibo ZK SPDX em `ProofCarryingOutput` sem expor bytes brutos
/// de `spdx_json` ou do artefato.
pub fn package_license_zk(
    receipt: ZkSpdxReceipt,
    spec: &LicensePolicy,
    policy_digest: Digest32,
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
) -> ProofCarryingOutput {
    let output = LicenseOutput {
        compatible: receipt.public_inputs.compatible,
        sbom_digest: receipt.public_inputs.sbom_digest,
        artifact_digest: receipt.public_inputs.artifact_digest,
    };
    ProofCarryingOutput::License(Box::new(LicenseProof {
        checker: receipt.public_inputs.checker.clone(),
        policy_digest,
        spec_digest: spec.digest(),
        intent_digest: intent.digest(),
        worker_digest: worker.digest(),
        input: None,
        output,
        zk_receipt: Some(receipt),
        tee_receipt: None,
    }))
}

/// Empacota um recibo TEE SPDX (Intel TDX DCAP) em `ProofCarryingOutput` sem
/// expor bytes brutos de `spdx_json` ou do artefato.
pub fn package_license_tee(
    receipt: TeeSpdxReceipt,
    spec: &LicensePolicy,
    policy_digest: Digest32,
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
) -> ProofCarryingOutput {
    let output = LicenseOutput {
        compatible: receipt.public_inputs.compatible,
        sbom_digest: receipt.public_inputs.sbom_digest,
        artifact_digest: receipt.public_inputs.artifact_digest,
    };
    ProofCarryingOutput::License(Box::new(LicenseProof {
        checker: receipt.public_inputs.checker.clone(),
        policy_digest,
        spec_digest: spec.digest(),
        intent_digest: intent.digest(),
        worker_digest: worker.digest(),
        input: None,
        output,
        zk_receipt: None,
        tee_receipt: Some(receipt),
    }))
}
