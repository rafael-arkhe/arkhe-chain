//! Testes de integração isolados no workspace `prover/` para `arkhe-spdx-prover`.
//!
//! Substitui o teste anteriormente acoplado em `kernel/arkhe-kernel/tests/formal_predicates.rs`,
//! mantendo `risc0-zkvm/prove` e as dependências transitivas LGPL-3.0-only (`malachite*`)
//! fora do `Cargo.lock` raiz.

use arkhe_core::{
    formal_proof::{
        LicenseInput, LicensePolicy, ProofCarryingOutput, SignedLicensePolicyRegistry,
        ZkLicenseConfig, ZkSpdxPublicInputs, ZkSpdxReceipt,
    },
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_spdx_eval::SpdxZkGuestInput;
use arkhe_spdx_prover::{
    guest_image_id, guest_program_binary, prove_spdx_zk, sign_policy_registry, sign_sbom_digest,
    SpdxZkGuestWitness, CHECKER_ZK,
};
use arkhe_verify_core::{hash::sha256, license, license_pco, spdx_zk};
use ed25519_dalek::SigningKey;
use risc0_zkvm::{Executor, ExecutorEnv, LocalProver};
use std::collections::{BTreeMap, BTreeSet};

fn governance_signed_registry(gov_key: &SigningKey) -> SignedLicensePolicyRegistry {
    let unsigned = SignedLicensePolicyRegistry {
        version: 1,
        registry_id: "arkhe-governance-spdx-registry-v1".into(),
        obligations: BTreeMap::from([
            (
                "MIT".into(),
                BTreeSet::from(["attribution".into(), "license-copy".into()]),
            ),
            (
                "BSD-2-Clause".into(),
                BTreeSet::from(["attribution".into()]),
            ),
            ("GPL-3.0-only".into(), BTreeSet::from(["source".into()])),
        ]),
        permitted_obligations: BTreeSet::from(["attribution".into(), "license-copy".into()]),
        governance_public_key: [0u8; 32],
        signature_hex: String::new(),
    };
    sign_policy_registry(unsigned, gov_key)
}

fn build_spdx_fixture(expr: &str) -> (SpdxZkGuestWitness, LicensePolicy) {
    let artifact = b"confidential enterprise artifact".to_vec();
    let checksum = hex::encode(sha256(&artifact));
    let json = serde_json::json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "confidential-sbom",
        "documentNamespace": "https://supplier.example/spdx/zk-1",
        "creationInfo": {
            "creators": ["Organization: Enterprise Supplier"],
            "created": "2026-12-11T00:00:00Z"
        },
        "documentDescribes": ["SPDXRef-root"],
        "packages": [{
            "SPDXID": "SPDXRef-root",
            "name": "confidential-pkg",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "licenseConcluded": expr,
            "licenseDeclared": expr,
            "copyrightText": "Copyright 2026 Supplier",
            "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}]
        }]
    });
    let input = LicenseInput {
        spdx_json: json.to_string(),
        artifact,
        sbom_signatures: vec![],
    };
    let gov_key = SigningKey::from_bytes(&[51u8; 32]);
    let issuer_key = SigningKey::from_bytes(&[52u8; 32]);
    let registry = governance_signed_registry(&gov_key);
    let spec = LicensePolicy {
        version: 1,
        obligations: registry.obligations.clone(),
        permitted_obligations: registry.permitted_obligations.clone(),
        require_zk: true,
        trusted_sbom_issuers: BTreeMap::new(),
        sbom_issuer_threshold: 1,
        zk_config: Some(ZkLicenseConfig {
            pinned_image_id: guest_image_id(),
            sbom_issuer_public_key: issuer_key.verifying_key().to_bytes(),
            governance_public_key: gov_key.verifying_key().to_bytes(),
            policy_registry_digest: registry.digest(),
        }),
        require_tee: false,
        tee_config: None,
        sigstore_oidc_policy: None,
    };
    let sbom_sig = sign_sbom_digest(input.sbom_digest(), &issuer_key);
    let witness = SpdxZkGuestWitness {
        input,
        sbom_issuer_signature_hex: sbom_sig,
        policy_registry: registry,
        blinding_salt: [0xA5u8; 32],
    };
    (witness, spec)
}

#[test]
fn prove_spdx_zk_rejects_unpinned_image_disabled_zk_invalid_sig_and_disallowed_license() {
    let (witness, spec) = build_spdx_fixture("MIT AND BSD-2-Clause");

    // 1. Política com `require_zk = false` falha antes da geração STARK.
    let mut non_zk_spec = spec.clone();
    non_zk_spec.require_zk = false;
    assert_eq!(
        prove_spdx_zk(&witness, &non_zk_spec).unwrap_err(),
        "policy does not enable ZK SPDX proving"
    );

    // 2. `pinned_image_id` divergente falha antes da geração STARK.
    let mut unpinned_spec = spec.clone();
    unpinned_spec.zk_config.as_mut().unwrap().pinned_image_id[0] ^= 1;
    assert_eq!(
        prove_spdx_zk(&witness, &unpinned_spec).unwrap_err(),
        "policy pins a different zkVM guest image ID"
    );

    // 3. Assinatura do emissor SBOM adulterada falha no pré-voo.
    let mut bad_sig_witness = witness.clone();
    bad_sig_witness.sbom_issuer_signature_hex = "00".repeat(64);
    assert!(prove_spdx_zk(&bad_sig_witness, &spec).is_err());

    // 4. Licença não permitida (`GPL-3.0-only`) falha no pré-voo.
    let (gpl_witness, gpl_spec) = build_spdx_fixture("GPL-3.0-only");
    assert!(prove_spdx_zk(&gpl_witness, &gpl_spec).is_err());
}

#[test]
fn spdx_zk_guest_execution_and_pco_packaging_match_verify_core_contract() {
    let (witness, spec) = build_spdx_fixture("MIT AND BSD-2-Clause");
    let img = guest_image_id();
    assert_eq!(img, spdx_zk::guest_image_id());

    // Executa o ELF convidado RISC Zero de forma determinística e decodifica o journal público.
    let guest_input = SpdxZkGuestInput {
        guest_image_id: img,
        input: witness.input.clone(),
        sbom_issuer_signature_hex: witness.sbom_issuer_signature_hex.clone(),
        policy_registry: witness.policy_registry.clone(),
        policy: spec.clone(),
    };
    let encoded = arkhe_spdx_eval::encode_guest_input(&guest_input).unwrap();
    let len = u32::try_from(encoded.len()).unwrap();
    let env = ExecutorEnv::builder()
        .write_slice(&len.to_le_bytes())
        .write_slice(&encoded)
        .build()
        .unwrap();
    let session = LocalProver::new("spdx-zk-integration")
        .execute(env, guest_program_binary())
        .expect("execução do guest ELF SPDX ZK deve ter sucesso para MIT AND BSD-2-Clause");

    let journal_bytes = session.journal.bytes;
    let public_inputs: ZkSpdxPublicInputs =
        postcard::from_bytes(&journal_bytes).expect("journal deve decodificar ZkSpdxPublicInputs");
    assert!(public_inputs.compatible);
    assert_eq!(public_inputs.checker, CHECKER_ZK);
    assert_eq!(public_inputs.guest_image_id, img);
    assert_eq!(public_inputs.sbom_digest, witness.input.sbom_digest());
    assert_eq!(
        public_inputs.artifact_digest,
        witness.input.artifact_digest()
    );

    let receipt = ZkSpdxReceipt {
        guest_image_id: img,
        journal_digest: public_inputs.digest(),
        public_inputs,
        journal_bytes,
        // Selo sintético: o verificador `arkhe-verify-core` deve rejeitá-lo em modo fail-closed.
        seal_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };

    let output = license_pco::propose_output(&witness.input);
    let policy_digest = Digest32([7u8; 32]);
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "test-formal".into(),
        module_version: "1".into(),
        input_digest: receipt.journal_digest,
        output_digest: output.digest(),
        evidence_refs: vec![output.sbom_digest],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "formal-zk-1".into(),
        formal_invariant_proof: None,
    };
    let intent = WorkIntent {
        requested_by: "operator".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target: output.artifact_digest,
        parameters_digest: output.digest(),
        context: vec![
            ContextEntry {
                kind: ContextKind::SourceReport,
                hash: receipt.journal_digest,
            },
            ContextEntry {
                kind: ContextKind::AnalysisRecord,
                hash: worker.digest(),
            },
        ],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"formal-zk-1"),
        claimed_created_at: 0,
    };

    let pco = license_pco::package_license_zk(receipt, &spec, policy_digest, &intent, &worker);
    let ProofCarryingOutput::License(lp) = pco else {
        unreachable!("package_license_zk deve retornar ProofCarryingOutput::License");
    };

    // O payload empacotado não vaza SBOM nem artefato bruto.
    assert!(lp.input.is_none());
    assert!(lp.zk_receipt.is_some());
    let serialized = serde_json::to_string(&lp).unwrap();
    assert!(!serialized.contains("confidential-sbom"));
    assert!(!serialized.contains("confidential enterprise artifact"));

    // Verificação fail-closed para selo inválido, entradas adulteradas e `pinned_image_id` divergente.
    assert!(license::verify(&lp, &spec, policy_digest, &intent, &worker).is_err());

    let mut tampered = lp.clone();
    tampered
        .zk_receipt
        .as_mut()
        .unwrap()
        .public_inputs
        .policy_registry_digest
        .0[0] ^= 1;
    assert!(license::verify(&tampered, &spec, policy_digest, &intent, &worker).is_err());

    let mut unpinned_spec = spec.clone();
    unpinned_spec.zk_config.as_mut().unwrap().pinned_image_id[0] ^= 1;
    assert!(license::verify(&lp, &unpinned_spec, policy_digest, &intent, &worker).is_err());
}
