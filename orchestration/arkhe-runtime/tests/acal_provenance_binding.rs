//! Teste consumidor ponta a ponta de vínculo criptográfico ACAL:
//! - Envelope canônico `KIND_ACAL_OBSERVATION` admitido no `WormGraph` MMR com prova de inclusão;
//! - Encadeamento causal da folha MMR ACAL nos `causal_parents` de `work-authorization`;
//! - Rejeição fail-closed de `AcalTauLabel::Confirmado` sem vínculo criptográfico completo;
//! - Emissão e verificação offline de recibo AFiR ML-DSA-65 vinculado a `AcalEvidenceBinding`.

use arkhe_afir::{AcalEvidenceBinding, AfirSigner, AfirVerifier, InvariantReceiptError};
use arkhe_agi_invariant_plane::{AgiInvariantVerifier, AgiStateInput, VerifyCoreBackend};
use arkhe_cognition_bridge::{AcalProvenance, AcalSchemaError, AcalTauLabel};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader, WorkEvidenceCommitter},
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::ContainmentGate;
use arkhe_mmr::verify_inclusion_proof_checked;
use arkhe_runtime::{
    server::{
        attach_acal_evidence_parent, build_canonical_acal_observation_envelope,
        KIND_ACAL_OBSERVATION,
    },
    Runtime,
};
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use std::sync::Arc;

struct AllowAllPolicy;

impl PolicyResolver for AllowAllPolicy {
    fn resolve(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

struct NominalTestSafetyClient {
    key: ed25519_dalek::SigningKey,
}

impl NominalTestSafetyClient {
    fn new() -> Self {
        Self {
            key: ed25519_dalek::SigningKey::from_bytes(&[0x73u8; 32]),
        }
    }

    fn sign(&self, phase: &str, label: &str) -> arkhe_kernel::SignedSafetyReceipt {
        use ed25519_dalek::Signer;
        let mut r = arkhe_kernel::SignedSafetyReceipt {
            seq: 1,
            prev_hash_hex: "0".repeat(64),
            phase: phase.into(),
            monotonic_ns: 1_000_000,
            subject: label.into(),
            payload_nonce: 1,
            applied_torque_nm: 0.0,
            released_to_wbc: true,
            allowed: true,
            safety_state: arkhe_kernel::safety_client::to_protocol_estop_state(
                arkhe_kernel::kill_switch_model::EStopState::Nominal,
            ),
            watchdog_stage: "NOMINAL".into(),
            hardware_estop_active: false,
            receipt_digest_hex: String::new(),
            signature_hex: String::new(),
            verifying_key_hex: hex::encode(self.key.verifying_key().as_bytes()),
        };
        let digest = r.canonical_digest();
        let sig = self.key.sign(&digest);
        r.receipt_digest_hex = hex::encode(digest);
        r.signature_hex = hex::encode(sig.to_bytes());
        r
    }
}

#[async_trait]
impl arkhe_kernel::CapabilityChecker for NominalTestSafetyClient {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> arkhe_gate::Decision {
        arkhe_gate::Decision::Allow {
            action: action.to_string(),
        }
    }
}

#[async_trait]
impl arkhe_kernel::SafetyPlaneClient for NominalTestSafetyClient {
    async fn fetch_status(
        &self,
    ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
        Ok(arkhe_kernel::SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            sto_latched: false,
            quick_stop_latched: false,
            audit_events: 1,
            audit_healthy: true,
            external_heartbeat_fresh: true,
            external_heartbeat_ttl_remaining_secs: Some(30),
            onchain_heartbeat_fresh: true,
        })
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &arkhe_kernel::PreDispatchActuatorCommand,
    ) -> Result<arkhe_kernel::PreDispatchClampResult, arkhe_kernel::SafetyClientError> {
        let receipt = self.sign("pre_dispatch_clamp", &cmd.joint_id);
        Ok(arkhe_kernel::PreDispatchClampResult {
            ok: true,
            code: "OK".into(),
            safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            released_to_wbc: true,
            applied_torque_nm: cmd.torque_nm,
            pre_token_clamp_applied: true,
            receipt: Some(receipt),
        })
    }

    fn verify_signed_receipt(
        &self,
        receipt: &arkhe_kernel::SignedSafetyReceipt,
    ) -> Result<(), arkhe_kernel::SafetyClientError> {
        receipt
            .verify(&self.key.verifying_key())
            .map_err(|err| arkhe_kernel::SafetyClientError::Rejected(err.to_string()))
    }

    async fn pre_dispatch(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("pre_dispatch", action))
    }

    async fn record_post_execution(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", outcome))
    }

    fn pre_dispatch_blocking(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("pre_dispatch", action))
    }

    fn record_post_execution_blocking(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", outcome))
    }
}

struct WormGraphWorkCommitter {
    graph: Arc<WormGraph>,
}

#[async_trait]
impl WorkEvidenceCommitter for WormGraphWorkCommitter {
    async fn commit_work(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        evidence: EvidenceEnvelope,
    ) -> Result<Digest32, String> {
        if worker.input_digest != intent.digest()
            || evidence.kind != "work-authorization"
            || evidence.subject != intent.digest()
            || evidence.payload_digest != worker.digest()
            || evidence.policy_digest.is_none()
            || evidence.causal_parents != worker.evidence_refs
        {
            return Err("inconsistent work admission".into());
        }
        // Constrói o envelope canônico de autorização preservando os causal_parents vinculados.
        let canonical = WormGraph::build_canonical_envelope(
            evidence.kind,
            evidence.subject,
            evidence.payload_digest,
            evidence.policy_digest,
            evidence.causal_parents,
        );
        self.graph.append_verified(canonical).await
    }
}

#[tokio::test]
async fn work_authorization_links_canonical_acal_mmr_leaf_and_rejects_unbound_confirmado() {
    // 1. Fail-closed: `CONFIRMADO` sem digest TEE de 32 bytes ou sem vínculos AFiR/MMR é rejeitado.
    let shallow_hw = AcalProvenance::HardwareAttested {
        attestation_digest: "sha256:short".into(),
        afir_receipt_digest: None,
        mmr_leaf_digest: None,
    };
    assert!(matches!(
        shallow_hw.validate_tau(AcalTauLabel::Confirmado),
        Err(AcalSchemaError::InvalidProvenanceTau { .. })
    ));

    let unbound_confirmado = AcalProvenance::HardwareAttested {
        attestation_digest: format!("blake3:{}", "a".repeat(64)),
        afir_receipt_digest: None,
        mmr_leaf_digest: None,
    };
    assert!(matches!(
        unbound_confirmado.validate_tau(AcalTauLabel::Confirmado),
        Err(AcalSchemaError::InvalidProvenanceTau { .. })
    ));

    // 2. Constrói intenção, proposta cognitiva canônica e envelope ACAL canônico no WormGraph.
    let graph = Arc::new(WormGraph::new());
    let policy_digest = Digest32::blake3(b"AKG:TEST:POLICY:v1\0", b"acal-e2e-policy");
    let policy = PolicyBinding {
        policy_id: "policy-acal-e2e".into(),
        policy_digest,
        version: 1,
    };
    let intent = WorkIntent {
        requested_by: "operator:acal-test".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"AKG:TEST:TARGET:v1\0", b"target-1"),
        parameters_digest: Digest32::blake3(b"AKG:TEST:PARAMS:v1\0", b"params-1"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"acal-e2e-req-1"),
        claimed_created_at: 1_760_000_000,
    };

    let verifier = VerifyCoreBackend::new();
    let formal_proof = verifier
        .check_state(&AgiStateInput {
            safety_e6: 920_000,
            utility_e6: 840_000,
            capability_e6: 510_000,
        })
        .expect("estado AGI válido deve produzir FormalInvariantProofRef");

    let mut worker_record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-cognition-bridge".into(),
        module_version: "0.1.0".into(),
        input_digest: intent.digest(),
        output_digest: intent.parameters_digest,
        evidence_refs: vec![],
        confidence_bps: Some(8_800),
        uncertainty_note: None,
        execution_id: "acal-e2e-exec-01".into(),
        formal_invariant_proof: Some(formal_proof),
    };

    let cognitive_env = WormGraph::build_canonical_envelope(
        "cognitive-proposal",
        intent.digest(),
        worker_record.digest(),
        Some(policy_digest),
        vec![],
    );
    let cognitive_hash = graph
        .append_verified(cognitive_env)
        .await
        .expect("envelope canônico cognitive-proposal deve ser admitido no WormGraph");

    let acal_payload_digest = Digest32::blake3(
        b"AKG:RUNTIME:ACAL:OBSERVATION:v1\0",
        br#"{"tau_status":"CONFIRMADO","ablation":"coupled"}"#,
    );

    // Controle negativo: envelope não-canônico (record_hash == payload_digest) é rejeitado pelo WormGraph.
    let non_canonical_acal = EvidenceEnvelope {
        record_hash: acal_payload_digest,
        kind: KIND_ACAL_OBSERVATION.into(),
        subject: intent.digest(),
        payload_digest: acal_payload_digest,
        policy_digest: Some(policy_digest),
        causal_parents: vec![cognitive_hash],
    };
    assert!(
        graph.append_verified(non_canonical_acal).await.is_err(),
        "WormGraph::append_verified deve rejeitar envelope KIND_ACAL_OBSERVATION não-canônico"
    );

    // Envelope canônico via helper de produção do arkhe-runtime.
    let acal_env = build_canonical_acal_observation_envelope(
        intent.digest(),
        acal_payload_digest,
        policy_digest,
        vec![cognitive_hash],
    );
    assert_eq!(
        acal_env.record_hash,
        WormGraph::compute_record_hash(&acal_env)
    );
    let acal_mmr_leaf = graph
        .append_verified(acal_env)
        .await
        .expect("envelope canônico KIND_ACAL_OBSERVATION deve ser admitido no WormGraph MMR");

    // Verifica prova de inclusão AKG-MMR-v2 para a folha ACAL.
    let inclusion_proof = graph
        .generate_inclusion_proof(acal_mmr_leaf)
        .await
        .expect("prova de inclusão MMR deve ser gerada para folha ACAL");
    let mmr_root = graph.mmr_root().await;
    verify_inclusion_proof_checked(&acal_mmr_leaf.0, &inclusion_proof, &mmr_root.0)
        .expect("prova de inclusão MMR da folha ACAL deve verificar contra a raiz atual");

    // 3. Vincula a folha MMR ACAL ao worker_record e persiste work-authorization.
    attach_acal_evidence_parent(&mut worker_record, acal_mmr_leaf);
    let agi_metrics = arkhe_kernel::agi_gate::AgiAuthorizationMetrics {
        transition: arkhe_cognition_bridge::AgiTransitionMetrics {
            prev: arkhe_cognition_bridge::AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 700_000,
            },
            next: arkhe_cognition_bridge::AgiStateMetrics {
                safety_e6: 960_000,
                utility_e6: 910_000,
                capability_e6: 750_000,
            },
            prev_violations: 0,
            next_violations: 0,
        },
        perturbed: Some(arkhe_cognition_bridge::AgiPerturbedStateMetrics {
            state: arkhe_cognition_bridge::AgiStateMetrics {
                safety_e6: 940_000,
                utility_e6: 890_000,
                capability_e6: 800_000,
            },
            radius_e6: 25_000,
        }),
        rsi_step_delta: Some(arkhe_cognition_bridge::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 1_000_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        }),
    };
    let cap_gate = arkhe_gate::Gate {
        capabilities: vec![arkhe_kernel::capability_for_intent(
            &intent,
            &policy,
            u64::try_from(intent.claimed_created_at).unwrap() + 3_600,
        )],
    };
    let runtime = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAllPolicy,
            cap_gate,
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        )
        .with_safety_plane_client(Arc::new(NominalTestSafetyClient::new()))
        .with_agi_gate_binding(arkhe_kernel::agi_gate::AgiGateBinding::embedded_wasm()),
    };
    let committer = WormGraphWorkCommitter {
        graph: Arc::clone(&graph),
    };
    let work_auth_hash = runtime
        .commit_proposed_work_with_metrics(&committer, &intent, &worker_record, &policy, &agi_metrics)
        .await
        .expect("commit_proposed_work_with_metrics deve persistir work-authorization vinculada à folha ACAL");

    let stored_auth = graph
        .get(work_auth_hash)
        .await
        .expect("leitura WormGraph")
        .expect("envelope work-authorization deve existir no WormGraph");
    assert_eq!(stored_auth.kind, "work-authorization");
    assert!(
        stored_auth.causal_parents.contains(&acal_mmr_leaf),
        "work-authorization deve conter a folha MMR canônica ACAL em causal_parents"
    );

    // 4. Emite recibo AFiR ML-DSA-65 vinculado ao worker_record + folha MMR ACAL e verifica offline.
    let keypair = MlDsa65KeyPair::generate();
    let trusted = vec![keypair.public.clone()];
    let signer = AfirSigner::new(keypair);
    let hw_tee_digest = Digest32::blake3(b"AKG:TEE:QUOTE:v1\0", b"sgx-tdx-quote-acal-01");

    let acal_binding = AcalEvidenceBinding {
        acal_observation_digest: acal_payload_digest.0,
        mmr_leaf_digest: acal_mmr_leaf.0,
        tau_status: "CONFIRMADO".into(),
        provenance: "hardware_attested".into(),
        hardware_attestation_digest: Some(hw_tee_digest.0),
    };
    let bound_receipt = signer
        .issue_invariant_acal_bound_receipt(
            "sess-acal-runtime-e2e",
            1,
            1_760_000_005,
            [0x77; 16],
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            &worker_record,
            &acal_binding,
        )
        .expect("recibo AFiR ML-DSA-65 vinculado a ACAL deve ser emitido");

    AfirVerifier::verify_invariant_bound_receipt(&bound_receipt, &trusted)
        .expect("verificação offline ML-DSA-65 do recibo AFiR + ACAL deve passar");

    // 5. Proveniência AcalProvenance::HardwareAttested com todos os vínculos é aceita para CONFIRMADO.
    let bound_provenance = AcalProvenance::HardwareAttested {
        attestation_digest: format!("blake3:{}", hw_tee_digest.to_hex()),
        afir_receipt_digest: Some(format!(
            "blake3:{}",
            hex::encode(bound_receipt.receipt.inference_root.0)
        )),
        mmr_leaf_digest: Some(format!("blake3:{}", acal_mmr_leaf.to_hex())),
    };
    bound_provenance
        .validate_tau(AcalTauLabel::Confirmado)
        .expect("CONFIRMADO com digest TEE + recibo AFiR + folha MMR deve ser aceito");

    // 6. Adulteração pós-assinatura no recibo AFiR falha fechado com BindingMismatch.
    let mut tampered = bound_receipt;
    tampered
        .acal_binding
        .as_mut()
        .unwrap()
        .acal_observation_digest[0] ^= 0xFF;
    assert!(matches!(
        AfirVerifier::verify_invariant_bound_receipt(&tampered, &trusted),
        Err(InvariantReceiptError::BindingMismatch)
    ));
}
