use arkhe_verify_core::license_pco;
#[path = "support/agi_test_gate.rs"]
mod agi_test_gate;

use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    formal_proof::*,
    work::*,
    worker::*,
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{AuthorizationDecision, ContainmentGate};
use arkhe_verify_core::{
    hash::sha256,
    mmr::{profile::AKG_MMR_V2_PROFILE_DIGEST_HEX, Mmr},
    payment, spdx_zk,
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
struct Policy {
    spec: FormalPredicate,
    deny: bool,
}
impl PolicyResolver for Policy {
    fn required_formal_predicate(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<FormalPredicate> {
        Some(self.spec.clone())
    }
    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["test-formal".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        if self.deny {
            PolicyVerdict::Deny("denied".into())
        } else {
            PolicyVerdict::Allow
        }
    }
}
#[derive(Clone)]
struct Store {
    worker: WorkerExecutionRecord,
    proof: Option<ProofCarryingOutput>,
    admitted: bool,
}
#[async_trait]
impl EvidenceReader for Store {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        if hash == self.worker.digest() {
            return Ok(Some(EvidenceEnvelope {
                record_hash: hash,
                kind: "WorkerExecutionRecord".into(),
                subject: self.worker.input_digest,
                payload_digest: hash,
                policy_digest: None,
                causal_parents: vec![],
            }));
        }
        if let Some(p) = &self.proof {
            if self.admitted && hash == p.digest() {
                return Ok(Some(EvidenceEnvelope {
                    record_hash: hash,
                    kind: "FormalProof".into(),
                    subject: self.worker.digest(),
                    payload_digest: hash,
                    policy_digest: Some(binding().policy_digest),
                    causal_parents: vec![self.worker.digest(), self.worker.input_digest],
                }));
            }
        }
        Ok(None)
    }
    async fn formal_proof(&self, _: Digest32) -> Result<Option<ProofCarryingOutput>, String> {
        Ok(self.proof.clone())
    }
}
fn binding() -> PolicyBinding {
    PolicyBinding {
        policy_id: "test-formal".into(),
        version: 1,
        policy_digest: Digest32([7; 32]),
    }
}
fn base(
    input: Digest32,
    output: Digest32,
    target: Digest32,
    refs: Vec<Digest32>,
) -> (WorkIntent, WorkerExecutionRecord) {
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "test-formal".into(),
        module_version: "1".into(),
        input_digest: input,
        output_digest: output,
        evidence_refs: refs,
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "formal-1".into(),
        formal_invariant_proof: None,
    };
    let intent = WorkIntent {
        requested_by: "operator".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target,
        parameters_digest: output,
        context: [
            vec![
                ContextEntry {
                    kind: ContextKind::SourceReport,
                    hash: input,
                },
                ContextEntry {
                    kind: ContextKind::AnalysisRecord,
                    hash: worker.digest(),
                },
            ],
            agi_test_gate::nominal_constitutional_signals(),
        ]
        .concat(),
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"formal-1"),
        claimed_created_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
    };
    (intent, worker)
}
fn test_attestation_key() -> SigningKey {
    SigningKey::from_bytes(&[0x7Au8; 32])
}

fn sign_test_attestation(
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
    pol: &PolicyBinding,
    now: i64,
) -> arkhe_kernel::SignedConstitutionalAttestation {
    let mut invariant_outcomes = BTreeMap::new();
    for inv in arkhe_core::ArkheInvariant::ALL {
        invariant_outcomes.insert(inv, arkhe_core::VerificationOutcome::Pass);
    }
    let payload = arkhe_kernel::ConstitutionalAttestationPayload {
        version: arkhe_kernel::attestation::CONSTITUTIONAL_ATTESTATION_VERSION,
        intent_digest: intent.digest(),
        operation_id: intent.operation_id(),
        request_identity: intent.request_identity.0,
        worker_digest: worker.digest(),
        policy_digest: pol.policy_digest,
        signals: arkhe_core::enforcement::ConstitutionalSignals {
            authority_origin: arkhe_core::enforcement::AuthorityOrigin::DeterministicKernel,
            discrete_outcomes_only: true,
            epistemic_class: arkhe_core::enforcement::EpistemicClass::VerifiedProof,
            canonical_hashing_valid: true,
            replay_detected: false,
            worker_self_check_passed: true,
            package_hash_verified: true,
            evidence_expired: false,
            epistemic_verified: true,
            substitutes_economic_bond_for_proof: false,
            treats_epistemic_proof_as_economic_security: false,
            validity_depends_on_compensation: false,
            auto_grants_economic_entitlement: false,
            evidence_context_sufficient: true,
            independent_verification_present: true,
            guardrail_weakening_detected: false,
            confidence_override_requested: false,
            within_constitutional_envelope: true,
            autonomous_expansion_requested: false,
            unsupervised_replication_requested: false,
        },
        invariant_outcomes,
        agi_metrics: arkhe_kernel::AttestedAgiMetrics::from(agi_test_gate::valid_agi_metrics()),
        issued_at: now,
        expires_at: now + 300,
        compute_receipt_digest: None,
    };
    arkhe_kernel::SignedConstitutionalAttestation::sign(payload, &test_attestation_key())
        .expect("sign test constitutional attestation")
}

async fn allowed(i: &WorkIntent, w: &WorkerExecutionRecord, p: &Policy, s: &Store) -> bool {
    let pol = binding();
    let now = i.claimed_created_at;
    let attestation = sign_test_attestation(i, w, &pol, now);
    matches!(
        ContainmentGate::with_capability_gate(
            p.clone(),
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(i, &pol, u64::MAX)],
            },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        )
        .with_agi_gate_binding(agi_test_gate::test_agi_gate_binding())
        .with_attestation_verifying_key(test_attestation_key().verifying_key())
        .with_safety_plane_client(std::sync::Arc::new(
            agi_test_gate::NominalTestSafetyClient::new(),
        ))
        .authorize_admitted_with_attestation(i, w, &pol, s, &attestation, now)
        .await,
        AuthorizationDecision::Allow { .. }
    )
}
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
    spdx_zk::sign_policy_registry(unsigned, gov_key)
}

fn license_fixture(expr: &str) -> (WorkIntent, WorkerExecutionRecord, Policy, Store) {
    let artifact = b"test artifact".to_vec();
    let checksum: String = sha256(&artifact)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let json = serde_json::json!({"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"test","documentNamespace":"https://example.test/spdx/1","creationInfo":{"creators":["Tool: test"],"created":"2026-10-22T00:00:00Z"},"documentDescribes":["SPDXRef-root"],"packages":[{"SPDXID":"SPDXRef-root","name":"test","downloadLocation":"NOASSERTION","filesAnalyzed":false,"licenseConcluded":expr,"licenseDeclared":expr,"copyrightText":"test copyright","checksums":[{"algorithm":"SHA256","checksumValue":checksum}]}]});
    let issuer_key = SigningKey::from_bytes(&[52u8; 32]);
    let mut input = LicenseInput {
        spdx_json: json.to_string(),
        artifact,
        sbom_signatures: vec![],
    };
    let sbom_sig = issuer_key.sign(&input.sbom_origin_message());
    let sbom_sig_hex: String = sbom_sig
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    input.sbom_signatures.push(SbomIssuerSignature {
        key_id: "sbom-issuer-v1".into(),
        signature_hex: sbom_sig_hex,
    });
    let gov_key = SigningKey::from_bytes(&[51u8; 32]);
    let registry = governance_signed_registry(&gov_key);
    spdx_zk::verify_policy_registry(&registry, &gov_key.verifying_key().to_bytes()).unwrap();
    let spec = LicensePolicy {
        version: 1,
        obligations: registry.obligations,
        permitted_obligations: registry.permitted_obligations,
        require_zk: false,
        trusted_sbom_issuers: BTreeMap::from([(
            "sbom-issuer-v1".into(),
            issuer_key.verifying_key().to_bytes(),
        )]),
        sbom_issuer_threshold: 1,
        zk_config: None,
        require_tee: false,
        tee_config: None,
        sigstore_oidc_policy: None,
    };
    let output = license_pco::propose_output(&input);
    let (i, w) = base(
        input.digest(),
        output.digest(),
        input.artifact_digest(),
        vec![input.sbom_digest()],
    );
    let proof = license_pco::prove_license(input, &spec, binding().policy_digest, &i, &w);
    let p = Policy {
        spec: FormalPredicate::License(spec),
        deny: false,
    };
    let s = Store {
        worker: w.clone(),
        proof: Some(proof),
        admitted: true,
    };
    (i, w, p, s)
}

#[derive(serde::Deserialize)]
struct GoldenZkSpdxReceiptFixture {
    guest_image_id: [u8; 32],
    public_inputs: ZkSpdxPublicInputs,
    journal_digest: Digest32,
    journal_bytes_b64: String,
    seal_bytes_b64: String,
}

/// Carrega o recibo ZK-SPDX determinístico (golden fixture) gerado pelo workspace `prover/`.
fn load_golden_zk_spdx_receipt() -> ZkSpdxReceipt {
    use base64::Engine as _;

    let raw: GoldenZkSpdxReceiptFixture =
        serde_json::from_str(include_str!("fixtures/spdx_zk_receipt_golden.json"))
            .expect("golden fixture ZK-SPDX deve ser JSON válido");
    let journal_bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.journal_bytes_b64)
        .expect("journal_bytes_b64 do golden fixture ZK-SPDX deve ser base64 válido");
    let seal_bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.seal_bytes_b64)
        .expect("seal_bytes_b64 do golden fixture ZK-SPDX deve ser base64 válido");

    ZkSpdxReceipt {
        guest_image_id: raw.guest_image_id,
        public_inputs: raw.public_inputs,
        journal_digest: raw.journal_digest,
        journal_bytes,
        seal_bytes,
    }
}

fn zk_license_fixture(expr: &str) -> (WorkIntent, WorkerExecutionRecord, Policy, Store) {
    assert_eq!(
        expr, "MIT AND BSD-2-Clause",
        "o golden fixture ZK-SPDX corresponde à expressão determinística \"MIT AND BSD-2-Clause\""
    );
    let artifact = b"confidential enterprise artifact".to_vec();
    let checksum: String = sha256(&artifact)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let json = serde_json::json!({"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"confidential-sbom","documentNamespace":"https://supplier.example/spdx/zk-1","creationInfo":{"creators":["Organization: Enterprise Supplier"],"created":"2026-12-11T00:00:00Z"},"documentDescribes":["SPDXRef-root"],"packages":[{"SPDXID":"SPDXRef-root","name":"confidential-pkg","downloadLocation":"NOASSERTION","filesAnalyzed":false,"licenseConcluded":expr,"licenseDeclared":expr,"copyrightText":"Copyright 2026 Supplier","checksums":[{"algorithm":"SHA256","checksumValue":checksum}]}]});
    let input = LicenseInput {
        spdx_json: json.to_string(),
        artifact,
        sbom_signatures: vec![],
    };
    let gov_key = SigningKey::from_bytes(&[51u8; 32]);
    let issuer_key = SigningKey::from_bytes(&[52u8; 32]);
    let registry = governance_signed_registry(&gov_key);
    let image_id = spdx_zk::guest_image_id();
    let spec = LicensePolicy {
        version: 1,
        obligations: registry.obligations.clone(),
        permitted_obligations: registry.permitted_obligations.clone(),
        require_zk: true,
        trusted_sbom_issuers: BTreeMap::new(),
        sbom_issuer_threshold: 1,
        zk_config: Some(ZkLicenseConfig {
            pinned_image_id: image_id,
            sbom_issuer_public_key: issuer_key.verifying_key().to_bytes(),
            governance_public_key: gov_key.verifying_key().to_bytes(),
            policy_registry_digest: registry.digest(),
        }),
        require_tee: false,
        tee_config: None,
        sigstore_oidc_policy: None,
    };
    // Valida o recibo STARK determinístico contra arkhe-verify-core sem invocar arkhe-spdx-prover.
    let receipt = load_golden_zk_spdx_receipt();
    spdx_zk::verify_spdx_zk_receipt(&receipt, &spec)
        .expect("recibo ZK-SPDX determinístico deve validar em arkhe-verify-core");
    let output = license_pco::propose_output(&input);
    assert_eq!(receipt.public_inputs.sbom_digest, output.sbom_digest);
    assert_eq!(
        receipt.public_inputs.artifact_digest,
        output.artifact_digest
    );
    let (i, w) = base(
        receipt.journal_digest,
        output.digest(),
        output.artifact_digest,
        vec![output.sbom_digest],
    );
    let proof = license_pco::package_license_zk(receipt, &spec, binding().policy_digest, &i, &w);
    let p = Policy {
        spec: FormalPredicate::License(spec),
        deny: false,
    };
    let s = Store {
        worker: w.clone(),
        proof: Some(proof),
        admitted: true,
    };
    (i, w, p, s)
}

#[tokio::test]
async fn spdx_obligations_support_and_or_and_reject_unknown_or_disallowed_terms() {
    for (expr, pass) in [
        ("MIT AND BSD-2-Clause", true),
        ("GPL-3.0-only OR MIT", true),
        ("MIT AND GPL-3.0-only", false),
        ("GPL-3.0-only", false),
        ("NOASSERTION", false),
        ("NONE", false),
        ("Unknown-License", false),
        ("MIT WITH LLVM-exception", false),
    ] {
        let (i, w, p, s) = license_fixture(expr);
        assert_eq!(allowed(&i, &w, &p, &s).await, pass, "{expr}");
    }
}
#[tokio::test]
async fn license_tampering_policy_swap_and_replay_are_rejected() {
    let (i, w, p, mut s) = license_fixture("MIT");
    assert!(allowed(&i, &w, &p, &s).await);
    let Some(ProofCarryingOutput::License(proof)) = &mut s.proof else {
        unreachable!()
    };
    proof.input.as_mut().unwrap().artifact[0] ^= 1;
    assert!(!allowed(&i, &w, &p, &s).await);
    let (i, w, mut p, s) = license_fixture("MIT");
    let FormalPredicate::License(spec) = &mut p.spec else {
        unreachable!()
    };
    spec.permitted_obligations.clear();
    assert!(!allowed(&i, &w, &p, &s).await);
    let (mut i, w, p, s) = license_fixture("MIT");
    i.request_identity = RequestIdentity::new(b"different");
    assert!(!allowed(&i, &w, &p, &s).await);
}
#[tokio::test]
async fn absent_unadmitted_or_wrong_kind_formal_proof_never_authorizes() {
    let (i, w, p, mut s) = license_fixture("MIT");
    s.admitted = false;
    assert!(!allowed(&i, &w, &p, &s).await);
    s.proof = None;
    assert!(!allowed(&i, &w, &p, &s).await);
    assert!(matches!(
        ContainmentGate::new(p).authorize(&i, Some(&w), &binding()),
        AuthorizationDecision::Reject { .. }
    ));
}
#[tokio::test]
async fn zk_requirement_and_governance_denial_cannot_be_bypassed() {
    let (i, w, mut p, s) = license_fixture("MIT");
    p.deny = true;
    assert!(!allowed(&i, &w, &p, &s).await);
    let (i, w, mut p, mut s) = license_fixture("MIT");
    let FormalPredicate::License(spec) = &mut p.spec else {
        unreachable!()
    };
    spec.require_zk = true;
    let Some(ProofCarryingOutput::License(proof)) = &mut s.proof else {
        unreachable!()
    };
    proof.spec_digest = spec.digest();
    assert!(!allowed(&i, &w, &p, &s).await);
}

#[tokio::test]
async fn containment_gate_accepts_valid_zk_spdx_proof_and_rejects_tampering_or_unpinned_image() {
    let (i, w, p, s) = zk_license_fixture("MIT AND BSD-2-Clause");
    // O payload empacotado não expõe bytes brutos de SBOM nem do artefato.
    let Some(ProofCarryingOutput::License(lp)) = &s.proof else {
        unreachable!()
    };
    assert!(lp.input.is_none());
    assert!(lp.zk_receipt.is_some());
    assert!(allowed(&i, &w, &p, &s).await);

    // Entradas públicas adulteradas são rejeitadas.
    let mut tampered_s = s.clone();
    let Some(ProofCarryingOutput::License(lp)) = &mut tampered_s.proof else {
        unreachable!()
    };
    lp.zk_receipt
        .as_mut()
        .unwrap()
        .public_inputs
        .policy_registry_digest
        .0[0] ^= 1;
    assert!(!allowed(&i, &w, &p, &tampered_s).await);

    // `pinned_image_id` divergente é rejeitado.
    let mut unpinned_p = p.clone();
    let FormalPredicate::License(spec) = &mut unpinned_p.spec else {
        unreachable!()
    };
    spec.zk_config.as_mut().unwrap().pinned_image_id[0] ^= 1;
    assert!(!allowed(&i, &w, &unpinned_p, &s).await);

    // Selo STARK adulterado é rejeitado em modo fail-closed.
    let mut bad_seal_s = s.clone();
    let Some(ProofCarryingOutput::License(lp)) = &mut bad_seal_s.proof else {
        unreachable!()
    };
    lp.zk_receipt.as_mut().unwrap().seal_bytes[0] ^= 0xFF;
    assert!(!allowed(&i, &w, &p, &bad_seal_s).await);

    // Anexar entrada bruta em modo ZK é rejeitado.
    let mut leaky_s = s.clone();
    let Some(ProofCarryingOutput::License(lp)) = &mut leaky_s.proof else {
        unreachable!()
    };
    lp.input = Some(LicenseInput {
        spdx_json: "{}".into(),
        artifact: b"raw".to_vec(),
        sbom_signatures: vec![],
    });
    assert!(!allowed(&i, &w, &p, &leaky_s).await);
}

fn sign_ap2_jws(
    key: &SigningKey,
    header: &serde_json::Value,
    payload: &serde_json::Value,
) -> String {
    let h = payment::b64url_encode(&serde_json::to_vec(header).unwrap());
    let p = payment::b64url_encode(&serde_json::to_vec(payload).unwrap());
    let signing_input = format!("{h}.{p}");
    let sig = payment::b64url_encode(&key.sign(signing_input.as_bytes()).to_bytes());
    format!("{signing_input}.{sig}")
}

fn make_sd_disclosure(salt: &str, name: &str, value: serde_json::Value) -> (String, String) {
    let raw = payment::b64url_encode(
        &serde_json::to_vec(&serde_json::json!([salt, name, value])).unwrap(),
    );
    let digest = payment::b64url_encode(&sha256(raw.as_bytes()));
    (raw, digest)
}

#[derive(Clone)]
struct SdJwtOptions {
    autonomous: bool,
    amount_minor: u64,
    max_amount_minor: u64,
    expires_at: i64,
    include_optional_memo: bool,
    native_profile: bool,
}

impl Default for SdJwtOptions {
    fn default() -> Self {
        Self {
            autonomous: false,
            amount_minor: 100,
            max_amount_minor: 500,
            expires_at: 100,
            include_optional_memo: false,
            native_profile: false,
        }
    }
}

fn payment_fixture_with_options(
    opts: SdJwtOptions,
) -> (WorkIntent, WorkerExecutionRecord, Policy, Store) {
    let issuer = SigningKey::from_bytes(&[31; 32]);
    let holder = SigningKey::from_bytes(&[32; 32]);
    let checkout = sign_ap2_jws(
        &issuer,
        &serde_json::json!({"alg": "EdDSA", "typ": "JWT", "kid": "ap2-issuer-1"}),
        &serde_json::json!({
            "payee": "merchant",
            "currency": "BRL",
            "amount_minor": opts.amount_minor,
        }),
    );
    let checkout_sha = sha256(checkout.as_bytes());
    let execution = PaymentExecution {
        network: "testnet".into(),
        payee: "merchant".into(),
        currency: "BRL".into(),
        amount_minor: opts.amount_minor,
        instrument_digest: Digest32([8; 32]),
        checkout_sha256: checkout_sha,
    };

    let (disc_payee, dig_payee) =
        make_sd_disclosure("salt-p", "payee", serde_json::json!("merchant"));
    let (disc_amt, dig_amt) = make_sd_disclosure(
        "salt-a",
        "amount_minor",
        serde_json::json!(opts.amount_minor),
    );
    let (disc_memo, dig_memo) =
        make_sd_disclosure("salt-m", "memo", serde_json::json!("invoice-42"));

    let holder_jwk = serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": payment::b64url_encode(&holder.verifying_key().to_bytes()),
    });
    let closed_jws = sign_ap2_jws(
        &issuer,
        &serde_json::json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": "ap2-issuer-1"}),
        &serde_json::json!({
            "vct": "ap2.mandate.closed",
            "sub": "operator",
            "jti": "ap2-closed-mandate-001",
            "open_mandate_jti": "ap2-open-mandate-001",
            "iat": 30,
            "exp": opts.expires_at,
            "network": "testnet",
            "currency": "BRL",
            "instrument_digest": Digest32([8; 32]).to_hex(),
            "checkout_sha256": Digest32(checkout_sha).to_hex(),
            "_sd_alg": "sha-256",
            "_sd": [dig_payee, dig_amt, dig_memo],
            "cnf": { "jwk": holder_jwk },
        }),
    );
    let prefix = if opts.include_optional_memo {
        format!("{closed_jws}~{disc_payee}~{disc_amt}~{disc_memo}~")
    } else {
        format!("{closed_jws}~{disc_payee}~{disc_amt}~")
    };
    let sd_hash = payment::b64url_encode(&sha256(prefix.as_bytes()));
    let kb_jwt = sign_ap2_jws(
        &holder,
        &serde_json::json!({"alg": "EdDSA", "typ": "kb+jwt"}),
        &serde_json::json!({"iat": 35, "aud": "arkhe-broker", "sd_hash": sd_hash}),
    );
    let closed = format!("{prefix}{kb_jwt}");

    let open = opts.autonomous.then(|| {
        let (disc_max, dig_max) = make_sd_disclosure(
            "salt-o",
            "max_amount_minor",
            serde_json::json!(opts.max_amount_minor),
        );
        let open_jws = sign_ap2_jws(
            &issuer,
            &serde_json::json!({"alg": "EdDSA", "typ": "vc+sd-jwt", "kid": "ap2-issuer-1"}),
            &serde_json::json!({
                "vct": "ap2.mandate.open",
                "sub": "operator",
                "jti": "ap2-open-mandate-001",
                "iat": 5,
                "exp": 200,
                "network": "testnet",
                "currency": "BRL",
                "allowed_payees": ["merchant"],
                "_sd_alg": "sha-256",
                "_sd": [dig_max],
            }),
        );
        format!("{open_jws}~{disc_max}~")
    });

    let (mut i, _) = base(
        Digest32::ZERO,
        execution.digest(),
        payment::closed_digest(&closed),
        vec![],
    );
    let role = Ap2RoleAttestation {
        bridge_profile: if opts.native_profile {
            payment::NATIVE_BRIDGE.into()
        } else {
            payment::BRIDGE.into()
        },
        ap2_version: "0.2".into(),
        role_id: "trusted-role".into(),
        flow: if opts.autonomous {
            Ap2Flow::Autonomous
        } else {
            Ap2Flow::Direct
        },
        principal: i.requested_by.clone(),
        operation_id: i.operation_id(),
        policy_digest: binding().policy_digest,
        closed_sha256: sha256(closed.as_bytes()),
        closed_mandate_id: payment::mandate_id_digest("ap2-closed-mandate-001"),
        open_sha256: open.as_ref().map(|s| sha256(s.as_bytes())),
        execution,
        signatures_validated: true,
        constraints_validated: true,
        checkout_binding_validated: true,
        open_issued_at: opts.autonomous.then_some(5),
        closed_issued_at: 30,
        validated_at: 38,
        expires_at: opts.expires_at,
    };
    let token = open.as_ref().unwrap_or(&closed);
    let mmr = Mmr::from_raw_leaves(&[token.as_bytes().to_vec()]);
    let root = mmr.root();
    let inclusion_proof = mmr.generate_proof(0).unwrap();
    let checkpoint = PaymentCheckpoint {
        profile_digest: AKG_MMR_V2_PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: 1,
        issued_at: if opts.autonomous { 20 } else { 35 },
    };
    let key = SigningKey::from_bytes(&[23; 32]);
    let log = SigningKey::from_bytes(&[24; 32]);
    let proof = PaymentProof {
        role_signature: key.sign(&role.digest().0).to_bytes().to_vec(),
        role,
        closed_sd_jwt: closed,
        open_sd_jwt: open,
        checkout_jwt: checkout,
        checkpoint_signature: log.sign(&checkpoint.digest().0).to_bytes().to_vec(),
        leaf_index: 0,
        proof: inclusion_proof,
    };
    let spec = PaymentPolicy {
        version: 2,
        role_id: "trusted-role".into(),
        role_public_key: key.verifying_key().to_bytes(),
        log_public_key: log.verifying_key().to_bytes(),
        retained_checkpoint: checkpoint,
        now: 40,
        max_role_age: 10,
        max_checkpoint_age: 30,
        pinned_jwks: Some(PinnedJwks {
            keys: vec![PinnedJwk {
                kid: "ap2-issuer-1".into(),
                kty: "OKP".into(),
                crv: "Ed25519".into(),
                x: payment::b64url_encode(&issuer.verifying_key().to_bytes()),
                alg: Some("EdDSA".into()),
            }],
        }),
    };
    let (_, w) = base(
        proof.role.digest(),
        proof.role.execution.digest(),
        i.target,
        vec![],
    );
    i.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: w.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: w.digest(),
        },
    ];
    i.context
        .extend(agi_test_gate::nominal_constitutional_signals());
    let s = Store {
        worker: w.clone(),
        proof: Some(ProofCarryingOutput::PaymentMandate(Box::new(proof))),
        admitted: true,
    };
    (
        i,
        w,
        Policy {
            spec: FormalPredicate::PaymentMandate(spec),
            deny: false,
        },
        s,
    )
}

fn payment_fixture(autonomous: bool) -> (WorkIntent, WorkerExecutionRecord, Policy, Store) {
    payment_fixture_with_options(SdJwtOptions {
        autonomous,
        ..Default::default()
    })
}
#[tokio::test]
async fn ap2_direct_and_autonomous_role_results_bind_exact_execution() {
    for autonomous in [false, true] {
        let (i, w, p, s) = payment_fixture(autonomous);
        assert!(allowed(&i, &w, &p, &s).await);
    }
}
#[tokio::test]
async fn ap2_tampering_and_false_role_results_fail_closed() {
    for case in 0..9 {
        let (i, w, p, mut s) = payment_fixture(true);
        let Some(ProofCarryingOutput::PaymentMandate(proof)) = &mut s.proof else {
            unreachable!()
        };
        match case {
            0 => proof.closed_sd_jwt.push('x'),
            1 => proof.open_sd_jwt = Some("other".into()),
            2 => proof.role_signature[0] ^= 1,
            3 => proof.role.constraints_validated = false,
            4 => proof.role.execution.amount_minor = 101,
            5 => proof.checkout_jwt.push('x'),
            6 => proof.checkpoint_signature[0] ^= 1,
            7 => proof.leaf_index = 1,
            _ => proof.role.ap2_version = "0.1".into(),
        }
        assert!(!allowed(&i, &w, &p, &s).await, "case {case}");
    }
}
#[tokio::test]
async fn ap2_retained_checkpoint_time_and_kind_are_enforced() {
    let (i, w, mut p, s) = payment_fixture(true);
    let FormalPredicate::PaymentMandate(spec) = &mut p.spec else {
        unreachable!()
    };
    spec.retained_checkpoint.issued_at = 31;
    assert!(!allowed(&i, &w, &p, &s).await);
    let (i, w, mut p, s) = payment_fixture(false);
    let FormalPredicate::PaymentMandate(spec) = &mut p.spec else {
        unreachable!()
    };
    spec.now = 100;
    assert!(!allowed(&i, &w, &p, &s).await);
    let (i, w, p, mut s) = payment_fixture(false);
    s.proof = license_fixture("MIT").3.proof;
    assert!(!allowed(&i, &w, &p, &s).await);
}

#[cfg(feature = "sqlite-broker")]
#[tokio::test]
async fn ap2_broker_persists_receipt_and_rejects_second_operation_for_same_closed_mandate() {
    use arkhe_kernel::{
        broker::{CapabilityBroker, CapabilityExecutor},
        broker_sqlite::SqliteDispatchJournal,
    };
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    struct DefaultOnlyExecutor;
    impl CapabilityExecutor for DefaultOnlyExecutor {
        fn execute(&mut self, _: &WorkIntent) -> Result<Vec<u8>, String> {
            Ok(b"should-not-run".to_vec())
        }
    }
    let default_path = std::env::temp_dir().join(format!(
        "arkhe-ap2-default-fail-{}.sqlite",
        uuid::Uuid::new_v4()
    ));
    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (di, dw, dp, ds) = payment_fixture(false);
    let default_att = sign_test_attestation(&di, &dw, &binding(), now_epoch);
    let mut default_broker = CapabilityBroker::new(
        ContainmentGate::with_capability_gate(
            dp,
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &di,
                    &binding(),
                    u64::MAX,
                )],
            },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        )
        .with_agi_gate_binding(agi_test_gate::test_agi_gate_binding())
        .with_attestation_verifying_key(test_attestation_key().verifying_key())
        .with_safety_plane_client(Arc::new(agi_test_gate::NominalTestSafetyClient::new())),
        SqliteDispatchJournal::open(&default_path).unwrap(),
        DefaultOnlyExecutor,
    )
    .with_constitutional_attestation(default_att);
    let default_err = default_broker
        .execute_payment(&di, &dw, &binding(), &ds)
        .await
        .expect_err("executor omitting execute_payment must fail closed");
    assert!(
        default_err.contains("executor lacks verified PaymentExecution adapter"),
        "unexpected error: {default_err}"
    );
    let _ = std::fs::remove_file(&default_path);

    struct Executor(Arc<AtomicUsize>);
    impl CapabilityExecutor for Executor {
        fn execute(&mut self, _: &WorkIntent) -> Result<Vec<u8>, String> {
            Err("payment must route through execute_payment".into())
        }
        fn execute_payment(
            &mut self,
            _: &WorkIntent,
            execution: &arkhe_core::formal_proof::PaymentExecution,
        ) -> Result<Vec<u8>, String> {
            assert_eq!(execution.amount_minor, 100);
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(b"paid".to_vec())
        }
    }
    let path = std::env::temp_dir().join(format!("arkhe-ap2-{}.sqlite", uuid::Uuid::new_v4()));
    let (i, w, p, s) = payment_fixture(false);
    let pay_att = sign_test_attestation(&i, &w, &binding(), now_epoch);
    let count = Arc::new(AtomicUsize::new(0));
    {
        let mut broker = CapabilityBroker::new(
            ContainmentGate::with_capability_gate(
                p.clone(),
                arkhe_gate::Gate {
                    capabilities: vec![arkhe_kernel::capability_for_intent(
                        &i,
                        &binding(),
                        u64::MAX,
                    )],
                },
                arkhe_kernel::kill_switch_model::EStopState::Nominal,
            )
            .with_agi_gate_binding(agi_test_gate::test_agi_gate_binding())
            .with_attestation_verifying_key(test_attestation_key().verifying_key())
            .with_safety_plane_client(Arc::new(agi_test_gate::NominalTestSafetyClient::new())),
            SqliteDispatchJournal::open(&path).unwrap(),
            Executor(count.clone()),
        )
        .with_constitutional_attestation(pay_att.clone());
        assert_eq!(
            broker
                .execute_payment(&i, &w, &binding(), &s)
                .await
                .unwrap(),
            b"paid"
        );
    }
    let mut broker = CapabilityBroker::new(
        ContainmentGate::with_capability_gate(
            p,
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &i,
                    &binding(),
                    u64::MAX,
                )],
            },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        )
        .with_agi_gate_binding(agi_test_gate::test_agi_gate_binding())
        .with_attestation_verifying_key(test_attestation_key().verifying_key())
        .with_safety_plane_client(Arc::new(agi_test_gate::NominalTestSafetyClient::new())),
        SqliteDispatchJournal::open(&path).unwrap(),
        Executor(count.clone()),
    )
    .with_constitutional_attestation(pay_att);
    assert_eq!(
        broker
            .execute_payment(&i, &w, &binding(), &s)
            .await
            .unwrap(),
        b"paid"
    );
    let (mut i, _, p, mut s) = payment_fixture(false);
    i.request_identity = RequestIdentity::new(b"another-operation");
    let Some(ProofCarryingOutput::PaymentMandate(proof)) = &mut s.proof else {
        unreachable!()
    };
    proof.role.operation_id = i.operation_id();
    proof.role_signature = SigningKey::from_bytes(&[23; 32])
        .sign(&proof.role.digest().0)
        .to_bytes()
        .to_vec();
    let (_, w) = base(
        proof.role.digest(),
        proof.role.execution.digest(),
        i.target,
        vec![],
    );
    i.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: w.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: w.digest(),
        },
    ];
    s.worker = w.clone();
    assert!(allowed(&i, &w, &p, &s).await); // Even valid fresh role evidence cannot spend the same closed mandate twice.
    assert!(broker
        .execute_payment(&i, &w, &binding(), &s)
        .await
        .is_err());
    assert_eq!(count.load(Ordering::SeqCst), 1);
    drop(broker);
    // A different SD-JWT presentation may disclose different claims while the
    // credential identifies the SAME closed mandate jti. It must not spend again.
    let (mut i, _, p, mut s) = payment_fixture_with_options(SdJwtOptions {
        autonomous: false,
        include_optional_memo: true,
        ..Default::default()
    });
    let Some(ProofCarryingOutput::PaymentMandate(proof)) = &mut s.proof else {
        unreachable!()
    };
    i.request_identity = RequestIdentity::new(b"alternate-presentation");
    proof.role.operation_id = i.operation_id();
    proof.role_signature = SigningKey::from_bytes(&[23; 32])
        .sign(&proof.role.digest().0)
        .to_bytes()
        .to_vec();
    let (_, w) = base(
        proof.role.digest(),
        proof.role.execution.digest(),
        i.target,
        vec![],
    );
    i.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: w.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: w.digest(),
        },
    ];
    s.worker = w.clone();
    assert!(allowed(&i, &w, &p, &s).await);
    let mut broker = CapabilityBroker::new(
        ContainmentGate::with_capability_gate(
            p,
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &i,
                    &binding(),
                    u64::MAX,
                )],
            },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        )
        .with_agi_gate_binding(agi_test_gate::test_agi_gate_binding()),
        SqliteDispatchJournal::open(&path).unwrap(),
        Executor(count.clone()),
    )
    .with_agi_metrics(agi_test_gate::valid_agi_metrics());
    assert!(broker
        .execute_payment(&i, &w, &binding(), &s)
        .await
        .is_err());
    assert_eq!(count.load(Ordering::SeqCst), 1);
    drop(broker);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn ap2_native_sd_jwt_rejects_tampered_disclosures_expired_mandates_and_constraint_violations()
{
    // 1. Out-of-bounds autonomous amount (closed > open max_amount_minor)
    let (i, w, p, s) = payment_fixture_with_options(SdJwtOptions {
        autonomous: true,
        amount_minor: 600,
        max_amount_minor: 500,
        ..Default::default()
    });
    assert!(!allowed(&i, &w, &p, &s).await);

    // 2. Expired closed mandate (exp <= now=40)
    let (i, w, p, s) = payment_fixture_with_options(SdJwtOptions {
        autonomous: false,
        expires_at: 40,
        ..Default::default()
    });
    assert!(!allowed(&i, &w, &p, &s).await);

    // 3. Tampered disclosure (validly recomputed hashes/checkpoint, but disclosure digest not in _sd)
    let (mut i, _, mut p, mut s) = payment_fixture(false);
    let Some(ProofCarryingOutput::PaymentMandate(proof)) = &mut s.proof else {
        unreachable!()
    };
    let (rogue_disc, _) = make_sd_disclosure("evil-salt", "extra", serde_json::json!("forged"));
    let mut parts: Vec<&str> = proof.closed_sd_jwt.split('~').collect();
    let kb = parts.pop().unwrap();
    parts.push(&rogue_disc);
    let tampered = format!("{}~{kb}", parts.join("~"));
    proof.closed_sd_jwt = tampered;
    proof.role.closed_sha256 = sha256(proof.closed_sd_jwt.as_bytes());
    i.target = payment::closed_digest(&proof.closed_sd_jwt);
    proof.role.operation_id = i.operation_id();
    let FormalPredicate::PaymentMandate(spec) = &mut p.spec else {
        unreachable!()
    };
    let tampered_mmr = Mmr::from_raw_leaves(&[proof.closed_sd_jwt.as_bytes().to_vec()]);
    spec.retained_checkpoint.root = tampered_mmr.root();
    proof.proof = tampered_mmr.generate_proof(0).unwrap();
    proof.checkpoint_signature = SigningKey::from_bytes(&[24; 32])
        .sign(&spec.retained_checkpoint.digest().0)
        .to_bytes()
        .to_vec();
    let (_, w) = base(
        proof.role.digest(),
        proof.role.execution.digest(),
        i.target,
        vec![],
    );
    i.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: w.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: w.digest(),
        },
    ];
    i.context
        .extend(agi_test_gate::nominal_constitutional_signals());
    s.worker = w.clone();
    assert!(!allowed(&i, &w, &p, &s).await);

    // 4. Legacy arkhe-ap2-payment-role@1 remains backward-compatible and enforces role signature
    let (i, w, p, mut s) = payment_fixture_with_options(SdJwtOptions {
        autonomous: true,
        native_profile: false,
        ..Default::default()
    });
    assert!(allowed(&i, &w, &p, &s).await);
    let Some(ProofCarryingOutput::PaymentMandate(proof)) = &mut s.proof else {
        unreachable!()
    };
    proof.role_signature[0] ^= 0xff;
    assert!(!allowed(&i, &w, &p, &s).await);
}

#[tokio::test]
async fn containment_gate_enforces_tee_spdx_policy_in_production_build() {
    use arkhe_core::formal_proof::{TeeCollateralPolicy, TeeLicenseConfig, TeeMeasurementPin};
    use arkhe_governance::{
        license_policy::{adopted_obligation_table, sign_license_policy_bundle},
        policy_bundle::TrustStore,
        tee_spdx_worker::{prove_spdx_in_tee, TdxQuoteAttestation, TdxQuoteProvider},
    };
    use std::collections::BTreeMap;

    struct SyntheticTdxProvider {
        mrtd: [u8; 48],
        rtmr0: [u8; 48],
    }

    impl TdxQuoteProvider for SyntheticTdxProvider {
        fn attest_report_data(&self, report_data: [u8; 64]) -> Result<TdxQuoteAttestation, String> {
            let mut quote = Vec::with_capacity(1100);
            // Header (48 bytes)
            quote.extend_from_slice(&4u16.to_le_bytes()); // version = 4
            quote.extend_from_slice(&2u16.to_le_bytes()); // att_key_type = ECDSA-256-with-P-256
            quote.extend_from_slice(&0x0000_0081u32.to_le_bytes()); // tee_type = TDX
            quote.extend_from_slice(&0u16.to_le_bytes()); // qe_svn
            quote.extend_from_slice(&0u16.to_le_bytes()); // pce_svn
            quote.extend_from_slice(&[0u8; 16]); // qe_vendor_id
            quote.extend_from_slice(&[0u8; 20]); // user_data
                                                 // TDReport10 (584 bytes)
            quote.extend_from_slice(&[0u8; 16]); // tee_tcb_svn
            quote.extend_from_slice(&[0u8; 48]); // mr_seam
            quote.extend_from_slice(&[0u8; 48]); // mr_signer_seam
            quote.extend_from_slice(&[0u8; 8]); // seam_attributes
            quote.extend_from_slice(&[0u8; 8]); // td_attributes
            quote.extend_from_slice(&[0u8; 8]); // xfam
            quote.extend_from_slice(&self.mrtd);
            quote.extend_from_slice(&[0x10u8; 48]); // mr_config_id
            quote.extend_from_slice(&[0x11u8; 48]); // mr_owner
            quote.extend_from_slice(&[0x12u8; 48]); // mr_owner_config
            quote.extend_from_slice(&self.rtmr0);
            quote.extend_from_slice(&[0u8; 48]); // rtmr1
            quote.extend_from_slice(&[0u8; 48]); // rtmr2
            quote.extend_from_slice(&[0u8; 48]); // rtmr3
            quote.extend_from_slice(&report_data);
            // AuthDataV4
            let mut qe_cert = Vec::new();
            qe_cert.extend_from_slice(&[0u8; 384]); // qe_report
            qe_cert.extend_from_slice(&[0u8; 64]); // qe_report_signature
            qe_cert.extend_from_slice(&0u16.to_le_bytes()); // qe_auth_data len = 0
            qe_cert.extend_from_slice(&5u16.to_le_bytes()); // inner cert_type = 5
            qe_cert.extend_from_slice(&0u32.to_le_bytes()); // inner cert body len = 0

            let mut auth = Vec::new();
            auth.extend_from_slice(&[0u8; 64]); // ecdsa_signature
            auth.extend_from_slice(&[0u8; 64]); // ecdsa_attestation_key
            auth.extend_from_slice(&6u16.to_le_bytes()); // cert_type = 6 (QE report cert data)
            auth.extend_from_slice(&(qe_cert.len() as u32).to_le_bytes());
            auth.extend_from_slice(&qe_cert);

            quote.extend_from_slice(&(auth.len() as u32).to_le_bytes());
            quote.extend_from_slice(&auth);
            Ok(TdxQuoteAttestation {
                raw_quote: quote,
                collateral: None,
            })
        }
    }

    let gov_key = SigningKey::from_bytes(&[0x51u8; 32]);
    let issuer_key = SigningKey::from_bytes(&[0x52u8; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert("gov-key-1", gov_key.verifying_key().to_bytes())
        .expect("insert governance trust anchor");

    let mut trusted_issuers = BTreeMap::new();
    trusted_issuers.insert("ci-issuer".into(), issuer_key.verifying_key().to_bytes());

    let (obligations, permitted) = adopted_obligation_table();
    let gov_policy = LicensePolicy {
        version: 1,
        obligations: obligations.clone(),
        permitted_obligations: permitted.clone(),
        require_zk: false,
        trusted_sbom_issuers: trusted_issuers.clone(),
        sbom_issuer_threshold: 1,
        zk_config: None,
        require_tee: false,
        tee_config: None,
        sigstore_oidc_policy: None,
    };
    let policy_bundle = sign_license_policy_bundle(
        &gov_policy,
        1,
        1,
        "arkhe-governance",
        "gov-key-1",
        1_700_000_000,
        1_700_086_400,
        &gov_key,
    )
    .expect("sign governance bundle");

    let artifact = b"confidential-kernel-release-artifact".to_vec();
    let checksum = hex::encode(sha256(&artifact));
    let spdx_json = serde_json::json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "confidential-tee-sbom",
        "documentNamespace": "https://supplier.example/spdx/tee-1",
        "creationInfo": {"creators": ["Organization: Enterprise Supplier"], "created": "2026-12-11T00:00:00Z"},
        "documentDescribes": ["SPDXRef-Pkg"],
        "packages": [{
            "SPDXID": "SPDXRef-Pkg",
            "name": "core",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "licenseConcluded": "MIT",
            "licenseDeclared": "MIT",
            "copyrightText": "Copyright 2026 Supplier",
            "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}]
        }]
    })
    .to_string();
    let mut input = LicenseInput {
        spdx_json,
        artifact,
        sbom_signatures: vec![],
    };
    let sig = issuer_key.sign(&input.sbom_origin_message());
    input.sbom_signatures.push(SbomIssuerSignature {
        key_id: "ci-issuer".into(),
        signature_hex: hex::encode(sig.to_bytes()),
    });

    let mut trusted_issuers = BTreeMap::new();
    trusted_issuers.insert("ci-issuer".into(), issuer_key.verifying_key().to_bytes());

    let mrtd = [0x22u8; 48];
    let rtmr0 = [0x33u8; 48];
    let spec = LicensePolicy {
        version: 1,
        obligations,
        permitted_obligations: permitted,
        require_zk: false,
        trusted_sbom_issuers: trusted_issuers,
        sbom_issuer_threshold: 1,
        zk_config: None,
        require_tee: true,
        tee_config: Some(TeeLicenseConfig {
            pinned_measurements: vec![TeeMeasurementPin {
                mr_td_hex: hex::encode(mrtd),
                rtmrs_hex: [Some(hex::encode(rtmr0)), None, None, None],
            }],
            collateral_policy: TeeCollateralPolicy::StrictLivePccs,
            max_collateral_ttl_secs: 86_400,
            governance_key_id: "gov-key-1".into(),
            governance_public_key: gov_key.verifying_key().to_bytes(),
            policy_bundle_digest: policy_bundle.digest(),
            min_policy_version: 1,
            allowed_tcb_statuses: vec!["UpToDate".into()],
        }),
        sigstore_oidc_policy: None,
    };

    let provider = SyntheticTdxProvider { mrtd, rtmr0 };
    let receipt = prove_spdx_in_tee(
        &input,
        &policy_bundle,
        &spec,
        &trust_store,
        1,
        1_700_000_000,
        &provider,
    )
    .expect("TEE worker proves confidential SPDX compliance");

    let output = license_pco::propose_output(&input);
    let (i, w) = base(
        receipt.journal_digest,
        output.digest(),
        output.artifact_digest,
        vec![output.sbom_digest],
    );
    let proof = license_pco::package_license_tee(receipt, &spec, binding().policy_digest, &i, &w);
    let ProofCarryingOutput::License(ref lp) = proof else {
        unreachable!()
    };
    // Non-disclosure: raw SBOM and artifact bytes are omitted from the kernel payload.
    assert!(lp.input.is_none());
    assert!(lp.tee_receipt.is_some());

    let p = Policy {
        spec: FormalPredicate::License(spec),
        deny: false,
    };
    let s = Store {
        worker: w.clone(),
        proof: Some(proof.clone()),
        admitted: true,
    };
    // Production ContainmentGate runs real Intel TDX DCAP verification (no simulated bypass),
    // so a synthetic quote without valid Intel PCK/DCAP signature & collateral is rejected.
    assert!(!allowed(&i, &w, &p, &s).await);

    // Disclosing raw input alongside a TEE receipt is also rejected.
    let mut disclosed_proof = proof;
    if let ProofCarryingOutput::License(ref mut lp) = disclosed_proof {
        lp.input = Some(input);
    }
    let s_disclosed = Store {
        worker: w.clone(),
        proof: Some(disclosed_proof),
        admitted: true,
    };
    assert!(!allowed(&i, &w, &p, &s_disclosed).await);
}

#[ignore = "requires Intel TDX hardware DCAP quote and PCCS collateral"]
#[tokio::test]
async fn tdx_hardware_e2e_confidential_spdx_admitted_by_kernel() {
    use arkhe_core::formal_proof::{
        TeeCollateralPolicy, TeeLicenseConfig, TeeMeasurementPin, TeeSpdxCollateral,
    };
    use arkhe_governance::{
        license_policy::{adopted_obligation_table, sign_license_policy_bundle},
        policy_bundle::TrustStore,
        tee_spdx_worker::{prove_spdx_in_tee, TdxQuoteAttestation, TdxQuoteProvider},
    };
    use std::collections::BTreeMap;

    let quote_path = std::env::var("ARKHE_TDX_QUOTE_PATH")
        .expect("set ARKHE_TDX_QUOTE_PATH to a hardware TDX DCAP quote file");
    let collateral_path = std::env::var("ARKHE_TDX_COLLATERAL_JSON_PATH")
        .expect("set ARKHE_TDX_COLLATERAL_JSON_PATH to PCCS QuoteCollateralV3 JSON");
    let now_unix_secs: u64 = std::env::var("ARKHE_TDX_NOW_UNIX_SECS")
        .expect("set ARKHE_TDX_NOW_UNIX_SECS")
        .parse()
        .expect("valid unix timestamp");
    let mrtd_hex = std::env::var("ARKHE_TDX_PINNED_MRTD_HEX")
        .expect("set ARKHE_TDX_PINNED_MRTD_HEX (96 hex chars)");

    let raw_quote = std::fs::read(&quote_path).expect("read hardware TDX quote");
    let collateral_json = std::fs::read_to_string(&collateral_path).expect("read PCCS collateral");

    struct HardwareFixtureProvider {
        raw_quote: Vec<u8>,
        collateral: TeeSpdxCollateral,
    }
    impl TdxQuoteProvider for HardwareFixtureProvider {
        fn attest_report_data(
            &self,
            _report_data: [u8; 64],
        ) -> Result<TdxQuoteAttestation, String> {
            Ok(TdxQuoteAttestation {
                raw_quote: self.raw_quote.clone(),
                collateral: Some(self.collateral.clone()),
            })
        }
    }

    let gov_key = SigningKey::from_bytes(&[0x61u8; 32]);
    let issuer_key = SigningKey::from_bytes(&[0x62u8; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert("gov-hw-1", gov_key.verifying_key().to_bytes())
        .expect("insert hardware governance trust anchor");
    let mut trusted_issuers = BTreeMap::new();
    trusted_issuers.insert("ci-issuer".into(), issuer_key.verifying_key().to_bytes());
    let (obligations, permitted) = adopted_obligation_table();
    let gov_policy = LicensePolicy {
        version: 1,
        obligations: obligations.clone(),
        permitted_obligations: permitted.clone(),
        require_zk: false,
        trusted_sbom_issuers: trusted_issuers.clone(),
        sbom_issuer_threshold: 1,
        zk_config: None,
        require_tee: false,
        tee_config: None,
        sigstore_oidc_policy: None,
    };
    let policy_bundle = sign_license_policy_bundle(
        &gov_policy,
        1,
        1,
        "arkhe-governance",
        "gov-hw-1",
        now_unix_secs as i64,
        (now_unix_secs as i64).saturating_add(86_400),
        &gov_key,
    )
    .expect("sign governance bundle");

    let artifact = b"tdx-hardware-release-artifact".to_vec();
    let checksum = hex::encode(sha256(&artifact));
    let spdx_json = serde_json::json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "tdx-hardware-sbom",
        "documentNamespace": "https://supplier.example/spdx/tee-hw-1",
        "creationInfo": {"creators": ["Organization: Enterprise Supplier"], "created": "2026-12-11T00:00:00Z"},
        "documentDescribes": ["SPDXRef-Pkg"],
        "packages": [{
            "SPDXID": "SPDXRef-Pkg",
            "name": "core",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "licenseConcluded": "MIT",
            "licenseDeclared": "MIT",
            "copyrightText": "Copyright 2026 Supplier",
            "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}]
        }]
    })
    .to_string();
    let mut input = LicenseInput {
        spdx_json,
        artifact,
        sbom_signatures: vec![],
    };
    let sig = issuer_key.sign(&input.sbom_origin_message());
    input.sbom_signatures.push(SbomIssuerSignature {
        key_id: "ci-issuer".into(),
        signature_hex: hex::encode(sig.to_bytes()),
    });

    let mut trusted_issuers = BTreeMap::new();
    trusted_issuers.insert("ci-issuer".into(), issuer_key.verifying_key().to_bytes());

    let spec = LicensePolicy {
        version: 1,
        obligations,
        permitted_obligations: permitted,
        require_zk: false,
        trusted_sbom_issuers: trusted_issuers,
        sbom_issuer_threshold: 1,
        zk_config: None,
        require_tee: true,
        tee_config: Some(TeeLicenseConfig {
            pinned_measurements: vec![TeeMeasurementPin {
                mr_td_hex: mrtd_hex,
                rtmrs_hex: [None, None, None, None],
            }],
            collateral_policy: TeeCollateralPolicy::StrictLivePccs,
            max_collateral_ttl_secs: 86_400,
            governance_key_id: "gov-hw-1".into(),
            governance_public_key: gov_key.verifying_key().to_bytes(),
            policy_bundle_digest: policy_bundle.digest(),
            min_policy_version: 1,
            allowed_tcb_statuses: vec!["UpToDate".into()],
        }),
        sigstore_oidc_policy: None,
    };

    let provider = HardwareFixtureProvider {
        raw_quote,
        collateral: TeeSpdxCollateral {
            collateral_json,
            fetched_at_unix_us: now_unix_secs.saturating_mul(1_000_000),
            pccs_url: Some("https://api.trustedservices.intel.com/tdx/certification/v4".into()),
        },
    };
    let receipt = prove_spdx_in_tee(
        &input,
        &policy_bundle,
        &spec,
        &trust_store,
        1,
        now_unix_secs as i64,
        &provider,
    )
    .expect("hardware TDX quote proves confidential SPDX compliance");

    let output = license_pco::propose_output(&input);
    let (i, w) = base(
        receipt.journal_digest,
        output.digest(),
        output.artifact_digest,
        vec![output.sbom_digest],
    );
    let proof = license_pco::package_license_tee(receipt, &spec, binding().policy_digest, &i, &w);
    let p = Policy {
        spec: FormalPredicate::License(spec),
        deny: false,
    };
    let s = Store {
        worker: w.clone(),
        proof: Some(proof),
        admitted: true,
    };
    assert!(allowed(&i, &w, &p, &s).await);
}

#[tokio::test]
async fn lean4_refinement_accepts_valid_quorum_and_rejects_forged_untrusted_duplicate_or_replayed_proof(
) {
    let v1 = SigningKey::from_bytes(&[61u8; 32]);
    let v2 = SigningKey::from_bytes(&[62u8; 32]);
    let v3 = SigningKey::from_bytes(&[63u8; 32]);
    let rogue = SigningKey::from_bytes(&[64u8; 32]);

    let (mut i, w) = base(
        Digest32([10u8; 32]),
        Digest32([11u8; 32]),
        Digest32([12u8; 32]),
        vec![],
    );
    i.intent_type = WorkIntentType::DraftDocument;
    let pol_digest = binding().policy_digest;
    let spec = Lean4RefinementPolicy {
        required_kernel_mode: "lean4-ffi".into(),
        quorum_threshold: 2,
        total_verifiers: 3,
        policy_digest: pol_digest,
        trusted_verifiers: BTreeMap::from([
            ("verifier-1".into(), v1.verifying_key().to_bytes()),
            ("verifier-2".into(), v2.verifying_key().to_bytes()),
            ("verifier-3".into(), v3.verifying_key().to_bytes()),
        ]),
    };
    let p = Policy {
        spec: FormalPredicate::Lean4Refinement(spec),
        deny: false,
    };

    let sign_proof = |mut proof: Lean4RefinementProof, signers: &[(&str, &SigningKey)]| {
        let digest = proof.signing_digest();
        proof.quorum_signatures = signers
            .iter()
            .map(|(id, key)| Lean4VerifierSignature {
                verifier_id: (*id).into(),
                signature: key.sign(&digest.0).to_bytes().to_vec(),
            })
            .collect();
        Store {
            worker: w.clone(),
            proof: Some(ProofCarryingOutput::Lean4Refinement(Box::new(proof))),
            admitted: true,
        }
    };

    let base_proof = Lean4RefinementProof {
        intent_digest: i.digest(),
        proposal_digest: w.digest(),
        verdict_digest: Digest32([21u8; 32]),
        commit_certificate_digest: Digest32([22u8; 32]),
        policy_digest: pol_digest,
        kernel_mode: "lean4-ffi".into(),
        verdict_code: 0,
        approved: true,
        commit_lamport: 7,
        quorum_signatures: vec![],
    };

    // Quórum 2-de-3 válido é aprovado pelo ContainmentGate.
    let valid_store = sign_proof(
        base_proof.clone(),
        &[("verifier-1", &v1), ("verifier-2", &v2)],
    );
    assert!(allowed(&i, &w, &p, &valid_store).await);

    // Assinatura forjada é rejeitada em modo fail-closed.
    let mut forged_store = sign_proof(
        base_proof.clone(),
        &[("verifier-1", &v1), ("verifier-2", &v2)],
    );
    if let Some(ProofCarryingOutput::Lean4Refinement(proof)) = &mut forged_store.proof {
        proof.quorum_signatures[0].signature[0] ^= 0xFF;
    }
    assert!(!allowed(&i, &w, &p, &forged_store).await);

    // Assinatura duplicada do mesmo verificador não satisfaz quórum distinto.
    let dup_store = sign_proof(
        base_proof.clone(),
        &[("verifier-1", &v1), ("verifier-1", &v1)],
    );
    assert!(!allowed(&i, &w, &p, &dup_store).await);

    // Verificador fora de trusted_verifiers é rejeitado.
    let untrusted_store = sign_proof(
        base_proof.clone(),
        &[("verifier-1", &v1), ("rogue-verifier", &rogue)],
    );
    assert!(!allowed(&i, &w, &p, &untrusted_store).await);

    // Replay de prova assinada para outro WorkIntent é rejeitado.
    let mut other_intent = i.clone();
    other_intent.request_identity = RequestIdentity::new(b"formal-other-intent");
    let mut replayed_proof = base_proof.clone();
    replayed_proof.intent_digest = other_intent.digest();
    let replay_store = sign_proof(replayed_proof, &[("verifier-1", &v1), ("verifier-2", &v2)]);
    assert!(!allowed(&i, &w, &p, &replay_store).await);

    // proposal_digest divergente de worker.digest() é rejeitado mesmo com quórum válido.
    let mut wrong_proposal = base_proof;
    wrong_proposal.proposal_digest = Digest32([0xEEu8; 32]);
    let wrong_proposal_store =
        sign_proof(wrong_proposal, &[("verifier-1", &v1), ("verifier-2", &v2)]);
    assert!(!allowed(&i, &w, &p, &wrong_proposal_store).await);
}
