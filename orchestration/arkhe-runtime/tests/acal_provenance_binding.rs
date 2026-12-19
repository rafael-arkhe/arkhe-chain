//! Teste de integração ponta a ponta da vinculação criptográfica:
//! ACAL -> `WormGraph` MMR canônico -> `work-authorization` -> recibo `AFiR` ML-DSA-65.

use std::path::PathBuf;
use std::time::Duration;

use arkhe_afir::{AcalEvidenceBinding, AcalReceiptError, AfirSigner, AfirVerifier};
use arkhe_cognition_bridge::{
    AcalProvenance, AcalTauLabel, BridgeConfig, PythonCognitionBridge, TelemetryInput,
};
use arkhe_core::{
    evidence::EvidenceReader,
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_gate::Gate as CapabilityGate;
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{capability_for_intent, kill_switch_model::EStopState, ContainmentGate};
use arkhe_runtime::{
    acal_monitor::AcalMonitorService,
    server::{persist_cognitive_acal_and_commit_work, KIND_ACAL_OBSERVATION},
    Runtime,
};
use arkhe_wormgraph::WormGraph;

struct AllowAll;

impl PolicyResolver for AllowAll {
    fn resolve(&self, _intent: &WorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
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
            safety_state: arkhe_kernel::safety_client::to_protocol_estop_state(EStopState::Nominal),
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

#[async_trait::async_trait]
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

#[async_trait::async_trait]
impl arkhe_kernel::SafetyPlaneClient for NominalTestSafetyClient {
    async fn fetch_status(
        &self,
    ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
        Ok(arkhe_kernel::SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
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
            safety_state: EStopState::Nominal,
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
        action: &str,
        _outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", action))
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
        action: &str,
        _outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", action))
    }
}

fn sample_non_protected_intent() -> WorkIntent {
    WorkIntent {
        intent_type: WorkIntentType::Simulate,
        requested_by: "acal-provenance-test".into(),
        target: Digest32::blake3(b"AKG:TEST:TARGET:v1\0", b"acal-target"),
        parameters_digest: Digest32::blake3(b"AKG:TEST:PARAMS:v1\0", b"acal-params"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"acal-provenance-test-1"),
        claimed_created_at: 1_000,
    }
}

fn sample_policy() -> PolicyBinding {
    PolicyBinding {
        policy_id: "policy-acal-binding".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"AKG:TEST:POLICY:v1\0", b"policy-acal-binding"),
    }
}

fn sample_telemetry() -> TelemetryInput {
    TelemetryInput {
        cpu_usage: 22.0,
        memory_usage: 35.0,
        network_latency: 8.5,
        active_connections: 3.0,
        external_goal: Some("acal-provenance-binding-test".into()),
        ..Default::default()
    }
}

fn deterministic_fallback_bridge() -> PythonCognitionBridge {
    PythonCognitionBridge::new(BridgeConfig {
        python_bin: PathBuf::from("/nonexistent/python-for-deterministic-fallback"),
        runtime_dir: PathBuf::from("/nonexistent"),
        wall_timeout: Duration::from_secs(1),
        cpu_limit_secs: 1,
        ..BridgeConfig::default()
    })
}

#[tokio::test]
async fn work_authorization_links_canonical_acal_mmr_leaf_and_rejects_unbound_confirmado() {
    let intent = sample_non_protected_intent();
    let policy = sample_policy();
    let runtime = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAll,
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, 2_000)],
            },
            EStopState::Nominal,
        )
        .with_safety_plane_client(std::sync::Arc::new(NominalTestSafetyClient::new())),
    };
    let wormgraph = WormGraph::new();
    let monitor = AcalMonitorService::new();

    // 1. Executa avaliação cognitiva + monitoramento ACAL no runtime.
    let eval = runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            deterministic_fallback_bridge(),
            intent.clone(),
            sample_telemetry(),
            policy.clone(),
            &monitor,
        )
        .await
        .expect("avaliação cognitiva com fallback determinístico deve suceder");

    // 2. Persiste KIND_COGNITIVE_PROPOSAL, KIND_ACAL_OBSERVATION e work-authorization no WormGraph MMR.
    let next_state = arkhe_kernel::agi_gate::AgiStateMetrics {
        safety_e6: 910_000,
        utility_e6: 810_000,
        capability_e6: 550_000,
    };
    let agi_metrics = arkhe_kernel::AgiAuthorizationMetrics {
        transition: arkhe_kernel::agi_gate::AgiTransitionMetrics {
            prev: arkhe_kernel::agi_gate::AgiStateMetrics {
                safety_e6: 900_000,
                utility_e6: 800_000,
                capability_e6: 500_000,
            },
            prev_violations: 0,
            next: next_state,
            next_violations: 0,
        },
        perturbed: Some(arkhe_kernel::agi_gate::AgiPerturbedStateMetrics {
            state: next_state,
            radius_e6: 10_000,
        }),
        rsi_step_delta: Some(arkhe_kernel::agi_gate::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 10_000_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        }),
    };
    let mut bound_worker = eval.record.clone();
    bound_worker.output_digest = intent.parameters_digest;
    let committed = persist_cognitive_acal_and_commit_work(
        &runtime,
        &wormgraph,
        &intent,
        &policy,
        &eval,
        Some(bound_worker),
        Some(&agi_metrics),
    )
    .await
    .expect("WormGraph in-memory deve aceitar envelopes canônicos ACAL e work-authorization");

    // 3. Verifica que KIND_ACAL_OBSERVATION foi aceito pelo WormGraph com record_hash canônico e prova MMR.
    let acal_env = wormgraph
        .get(committed.acal_record_hash)
        .await
        .expect("leitura do WormGraph deve suceder")
        .expect("envelope KIND_ACAL_OBSERVATION deve existir no WormGraph");
    assert_eq!(acal_env.kind, KIND_ACAL_OBSERVATION);
    assert_eq!(acal_env.payload_digest, committed.acal_digest);
    assert_eq!(
        acal_env.record_hash,
        WormGraph::compute_record_hash(&acal_env),
        "record_hash de KIND_ACAL_OBSERVATION deve coincidir com WormGraph::compute_record_hash"
    );
    assert_eq!(
        acal_env.causal_parents,
        vec![committed.proposal_record_hash]
    );

    let mmr_proof = wormgraph
        .generate_inclusion_proof(committed.acal_record_hash)
        .await
        .expect("folha ACAL deve gerar prova de inclusão MMR");
    assert_eq!(mmr_proof.total_leaves, 3);

    // 4. Verifica que work-authorization referencia o record_hash canônico de KIND_ACAL_OBSERVATION em causal_parents.
    let work_auth_env = wormgraph
        .get(committed.work_authorization_hash)
        .await
        .expect("leitura do WormGraph deve suceder")
        .expect("envelope work-authorization deve existir no WormGraph");
    assert_eq!(work_auth_env.kind, "work-authorization");
    assert!(
        work_auth_env
            .causal_parents
            .contains(&committed.acal_record_hash),
        "work-authorization deve conter o record_hash canônico de KIND_ACAL_OBSERVATION em causal_parents"
    );

    // 5. Emite e verifica offline um recibo AFiR ML-DSA-65 vinculado à folha MMR canônica ACAL.
    let keypair = MlDsa65KeyPair::generate();
    let trusted = vec![keypair.public.clone()];
    let signer = AfirSigner::new(keypair);

    let derived_binding = AcalEvidenceBinding {
        acal_digest: committed.acal_digest.0,
        tau_label: AcalTauLabel::Derivado,
        provenance: AcalProvenance::InMemorySimulation,
        mmr_leaf_hash: committed.acal_record_hash.0,
        tee_quote_digest: None,
    };
    let bound_receipt = signer
        .issue_acal_bound_receipt(
            "sess-runtime-acal-001",
            1,
            1_760_000_200,
            [0x33; 16],
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            &committed.worker_record,
            &derived_binding,
        )
        .expect("emissão de recibo AFiR ML-DSA-65 para ACAL DERIVADO deve suceder");

    AfirVerifier::verify_acal_bound_receipt(&bound_receipt, &trusted)
        .expect("verificação offline do recibo AFiR vinculado ao ACAL deve passar");

    // 6. Adulteração de acal_digest no recibo AFiR deve falhar fechado.
    let mut tampered_receipt = bound_receipt;
    tampered_receipt.acal_binding.acal_digest[0] ^= 0xAA;
    assert!(matches!(
        AfirVerifier::verify_acal_bound_receipt(&tampered_receipt, &trusted),
        Err(AcalReceiptError::BindingMismatch)
    ));

    // 7. Declarar CONFIRMADO com attestation_digest arbitrário ou sem tee_quote_digest válido deve falhar fechado.
    let unbound_confirmado = AcalEvidenceBinding {
        acal_digest: committed.acal_digest.0,
        tau_label: AcalTauLabel::Confirmado,
        provenance: AcalProvenance::HardwareAttested {
            attestation_digest: "not-a-valid-32-byte-hex-digest".into(),
        },
        mmr_leaf_hash: committed.acal_record_hash.0,
        tee_quote_digest: Some([0x55; 32]),
    };
    assert!(matches!(
        signer.issue_acal_bound_receipt(
            "sess-runtime-acal-002",
            2,
            1_760_000_201,
            [0x34; 16],
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            &committed.worker_record,
            &unbound_confirmado,
        ),
        Err(AcalReceiptError::InvalidProvenanceTau(_))
    ));

    let valid_quote = [0x77; 32];
    let missing_quote_confirmado = AcalEvidenceBinding {
        acal_digest: committed.acal_digest.0,
        tau_label: AcalTauLabel::Confirmado,
        provenance: AcalProvenance::HardwareAttested {
            attestation_digest: format!("sha256:{}", hex::encode(valid_quote)),
        },
        mmr_leaf_hash: committed.acal_record_hash.0,
        tee_quote_digest: None,
    };
    assert!(matches!(
        signer.issue_acal_bound_receipt(
            "sess-runtime-acal-003",
            3,
            1_760_000_202,
            [0x35; 16],
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            &committed.worker_record,
            &missing_quote_confirmado,
        ),
        Err(AcalReceiptError::MissingOrZeroTeeQuoteDigest)
    ));
}
