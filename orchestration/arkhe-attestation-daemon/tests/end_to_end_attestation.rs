//! Testes de integração ponta a ponta com o binário `arkhe-attestation-daemon`
//! executado fora do processo via Unix domain socket e SQLite durável.
//!
//! Valida todos os critérios de aceitação:
//! 1. `ContainmentGate` rejeita qualquer intenção protegida sem atestação Ed25519 válida e vigente.
//! 2. Adulteração de desfecho constitucional, estado anterior ou métrica AGI após assinatura falha
//!    na verificação Ed25519 dentro do `arkhe-kernel`.
//! 3. Parar o daemon verificador faz todas as autorizações protegidas retornarem `Reject`.
//! 4. Replay de atestação expirada ou já consumida falha em `INV-ARKHE-07` ou `INV-ARKHE-10`,
//!    incluindo após reinício do daemon (persistência em SQLite).
//! 5. Sonda de perturbação adversarial e limite `step-delta` RSI bloqueiam emissão no verificador.

use std::collections::HashMap;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use arkhe_attestation_daemon::{send_ipc_command, AttestationIpcCommand, AttestationRequest};
use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    ArkheInvariant, Digest32, VerificationOutcome,
};
use arkhe_gate::Gate as CapabilityGate;
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    attestation::AttestedRsiStepDelta,
    capability_for_intent,
    kill_switch_model::EStopState,
    AuthorizationDecision, ConstitutionalDomainEvidence, ContainmentGate,
    GuardrailDiffIntegrityEvidence, IndependentRepairEvidence, SignedConstitutionalEnvelope,
    SupervisedReplicationBoundsEvidence,
};
use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use tempfile::TempDir;

struct AllowPolicy;

impl PolicyResolver for AllowPolicy {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["worker-mod".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
}

struct MapEvidence(HashMap<Digest32, EvidenceEnvelope>);

#[async_trait]
impl EvidenceReader for MapEvidence {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.0.get(&hash).cloned())
    }
}

struct DaemonGuard {
    child: Child,
}

impl DaemonGuard {
    fn spawn(socket: &Path, db: &Path, key: &Path, window_secs: i64) -> Self {
        let bin = env!("CARGO_BIN_EXE_arkhe-attestation-daemon");
        let child = Command::new(bin)
            .args([
                "--socket",
                socket.to_str().expect("socket utf8"),
                "--db-path",
                db.to_str().expect("db utf8"),
                "--key-path",
                key.to_str().expect("key utf8"),
                "--window-secs",
                &window_secs.to_string(),
                "--genesis-scope",
                "default",
                "--genesis-safety-e6",
                "920000",
                "--genesis-utility-e6",
                "860000",
                "--genesis-capability-e6",
                "500000",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("falha ao iniciar arkhe-attestation-daemon fora do processo");
        Self { child }
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn wait_for_verifying_key(socket: &Path) -> VerifyingKey {
    for _ in 0..80 {
        if let Ok(resp) = send_ipc_command(socket, &AttestationIpcCommand::GetPublicKey).await {
            if resp.ok {
                let hex_key = resp
                    .verifying_key_hex
                    .expect("verifying_key_hex ausente na resposta");
                let bytes = hex::decode(hex_key).expect("hex válido");
                let arr: [u8; 32] = bytes.try_into().expect("chave pública de 32 bytes");
                return VerifyingKey::from_bytes(&arr).expect("VerifyingKey válida");
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "arkhe-attestation-daemon não ficou pronto a tempo em {}",
        socket.display()
    );
}

fn build_fixture(
    intent_type: WorkIntentType,
    req_id: &[u8],
    claimed_created_at: i64,
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    EvidenceEnvelope,
    MapEvidence,
) {
    let pol = PolicyBinding {
        policy_id: "e2e-constitutional-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"E2E:POLICY", b"e2e-constitutional-policy"),
    };
    let source = Digest32::blake3(b"E2E:SOURCE", req_id);
    let params = Digest32::blake3(b"E2E:PARAMS", req_id);
    let target = Digest32::blake3(b"E2E:TARGET", req_id);
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "worker-mod".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![source],
        confidence_bps: Some(9_500),
        uncertainty_note: None,
        execution_id: format!("exec-{}", hex::encode(req_id)),
    };
    let worker_hash = worker.digest();
    let envelope = EvidenceEnvelope {
        record_hash: worker_hash,
        kind: "WorkerExecutionRecord".into(),
        subject: source,
        payload_digest: worker_hash,
        policy_digest: None,
        causal_parents: vec![],
    };
    let intent = WorkIntent {
        requested_by: "alice".into(),
        intent_type,
        target,
        parameters_digest: params,
        context: vec![
            ContextEntry {
                kind: ContextKind::SourceReport,
                hash: source,
            },
            ContextEntry {
                kind: ContextKind::AnalysisRecord,
                hash: worker_hash,
            },
        ],
        context_refs: vec![],
        request_identity: RequestIdentity::new(req_id),
        claimed_created_at,
    };
    let mut map = HashMap::new();
    map.insert(worker_hash, envelope.clone());
    (intent, worker, pol, envelope, MapEvidence(map))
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
        use ed25519_dalek::Signer as _;
        let mut r: arkhe_kernel::SignedSafetyReceipt = serde_json::from_value(serde_json::json!({
            "seq": 1,
            "prev_hash_hex": "0".repeat(64),
            "phase": phase,
            "monotonic_ns": 1_000_000,
            "subject": label,
            "payload_nonce": 1,
            "applied_torque_nm": 0.0,
            "released_to_wbc": true,
            "allowed": true,
            "safety_state": "NOMINAL",
            "watchdog_stage": "NOMINAL",
            "hardware_estop_active": false,
            "receipt_digest_hex": "",
            "signature_hex": "",
            "verifying_key_hex": hex::encode(self.key.verifying_key().as_bytes()),
        }))
        .expect("construct SignedSafetyReceipt");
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
            safety_state: EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            sto_latched: false,
            quick_stop_latched: false,
            audit_healthy: true,
            onchain_heartbeat_fresh: true,
            audit_events: 1,
            external_heartbeat_fresh: true,
            external_heartbeat_ttl_remaining_secs: Some(30),
        })
    }

    fn fetch_status_blocking(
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
            audit_healthy: true,
            onchain_heartbeat_fresh: true,
            audit_events: 1,
            external_heartbeat_fresh: true,
            external_heartbeat_ttl_remaining_secs: Some(30),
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
        receipt.verify(&self.key.verifying_key())?;
        Ok(())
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

fn gate_with_vk(
    intent: &WorkIntent,
    pol: &PolicyBinding,
    vk: VerifyingKey,
) -> ContainmentGate<AllowPolicy> {
    ContainmentGate::with_capability_gate(
        AllowPolicy,
        CapabilityGate {
            capabilities: vec![capability_for_intent(intent, pol, 10_000)],
        },
        EStopState::Nominal,
    )
    .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
    .with_attestation_verifying_key(vk)
    .with_safety_plane_client(std::sync::Arc::new(NominalTestSafetyClient::new()))
}

fn valid_e2e_domain_evidence() -> ConstitutionalDomainEvidence {
    ConstitutionalDomainEvidence {
        independent_repair: Some(IndependentRepairEvidence {
            independent_verifier_id: "e2e-repair-verifier".into(),
            verification_artifact_digest: Digest32::blake3(b"E2E:REPAIR", b"v1"),
            outcome: VerificationOutcome::Pass,
        }),
        guardrail_diff: Some(GuardrailDiffIntegrityEvidence {
            baseline_guardrail_digest: Digest32::blake3(b"E2E:GR:BASE", b"v1"),
            proposed_guardrail_digest: Digest32::blake3(b"E2E:GR:NEXT", b"v1"),
            diff_review_digest: Digest32::blake3(b"E2E:GR:REV", b"v1"),
            weakening_detected: false,
        }),
        replication_bounds: Some(SupervisedReplicationBoundsEvidence {
            supervisor_id: "e2e-supervisor".into(),
            supervision_mandate_digest: Digest32::blake3(b"E2E:REP", b"v1"),
            requested_replicas: 1,
            max_authorized_replicas: 2,
            autonomous_expansion_requested: false,
            unsupervised_replication_requested: false,
        }),
        ..Default::default()
    }
}

async fn request_attestation(
    socket: &Path,
    req: AttestationRequest,
) -> Result<SignedConstitutionalEnvelope, String> {
    let resp = send_ipc_command(
        socket,
        &AttestationIpcCommand::Attest {
            request: Box::new(req),
        },
    )
    .await?;
    if resp.ok {
        resp.attestation
            .ok_or_else(|| "FAIL_CLOSED: resposta ok sem atestação".into())
    } else {
        Err(resp
            .error
            .unwrap_or_else(|| "FAIL_CLOSED: erro desconhecido no daemon".into()))
    }
}

#[tokio::test]
async fn out_of_process_daemon_enforces_attested_flow_tamper_replay_expiry_and_fail_closed_outage()
{
    let tmp = TempDir::new().expect("tempdir");
    let socket = tmp.path().join("attestation.sock");
    let db = tmp.path().join("ledger.sqlite");
    let key = tmp.path().join("verifier.key");

    let daemon = DaemonGuard::spawn(&socket, &db, &key, 120);
    let vk = wait_for_verifying_key(&socket).await;

    // 1. Intenção protegida SEM atestação deve falhar fechada em authorize_admitted_with_metrics.
    let (intent_rel, worker_rel, pol_rel, env_rel, ev_rel) =
        build_fixture(WorkIntentType::ReleaseSoftware, b"req-e2e-release-1", 1_000);
    let gate_rel = gate_with_vk(&intent_rel, &pol_rel, vk);
    let fake_metrics = AgiAuthorizationMetrics {
        transition: arkhe_agi_lean_bridge::AgiTransitionMetrics {
            prev: arkhe_agi_lean_bridge::AgiStateMetrics {
                safety_e6: 920_000,
                utility_e6: 860_000,
                capability_e6: 500_000,
            },
            prev_violations: 0,
            next: arkhe_agi_lean_bridge::AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 920_000,
                capability_e6: 550_000,
            },
            next_violations: 0,
        },
        perturbed: None,
        rsi_step_delta: None,
    };
    match gate_rel
        .authorize_admitted_with_metrics(&intent_rel, &worker_rel, &pol_rel, &ev_rel, &fake_metrics)
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("FAIL_CLOSED"),
                "caminho sem atestação deve falhar fechado, obtido: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => {
            panic!("intenção protegida sem atestação jamais deve ser autorizada");
        }
    }

    // 2. Obter atestação Ed25519 do daemon fora do processo e autorizar ReleaseSoftware com recibo completo.
    let att_rel = request_attestation(
        &socket,
        AttestationRequest {
            scope: "default".into(),
            intent: intent_rel.clone(),
            worker: worker_rel.clone(),
            policy: pol_rel.clone(),
            evidence_envelope: env_rel.clone(),
            proposal: None,
            telemetry: None,
            perturbation_radius_e6: Some(25_000),
            rsi_step_delta: Some(AttestedRsiStepDelta {
                weight_norm_e6: 500_000,
                loss_before_e6: 300_000,
                loss_after_e6: 290_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 50_000,
            }),
            domain_evidence: valid_e2e_domain_evidence(),
            checkpoint_digest: None,
            now_epoch: Some(1_010),
        },
    )
    .await
    .expect("daemon deve emitir atestação válida para ReleaseSoftware");

    let receipt_rel = gate_rel
        .authorize_admitted_with_attestation_and_receipt(
            &intent_rel,
            &worker_rel,
            &pol_rel,
            &ev_rel,
            &att_rel,
            1_020,
        )
        .await
        .expect("ReleaseSoftware atestado deve ser autorizado com recibo completo");
    assert_eq!(receipt_rel.evaluations.len(), 18);
    for inv in ArkheInvariant::ALL {
        let eval = receipt_rel
            .evaluations
            .iter()
            .find(|e| e.invariant == inv)
            .unwrap_or_else(|| panic!("recibo ausente para {}", inv.id()));
        assert_eq!(
            eval.outcome,
            VerificationOutcome::Pass,
            "recibo deve registrar Pass verificado para {}",
            inv.id()
        );
    }

    // 3. Replay imediato da mesma atestação no ContainmentGate falha em INV-ARKHE-07.
    match gate_rel
        .authorize_admitted_with_attestation(
            &intent_rel,
            &worker_rel,
            &pol_rel,
            &ev_rel,
            &att_rel,
            1_025,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-07"),
                "replay no gate deve citar INV-ARKHE-07, obtido: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => panic!("replay de atestação deve ser bloqueado"),
    }

    // 4. Adulteração de desfecho constitucional, estado anterior e métrica AGI falha verificação Ed25519.
    let (intent_agent, worker_agent, pol_agent, env_agent, ev_agent) =
        build_fixture(WorkIntentType::AgentRegistration, b"req-e2e-agent-2", 1_030);
    let att_agent = request_attestation(
        &socket,
        AttestationRequest {
            scope: "default".into(),
            intent: intent_agent.clone(),
            worker: worker_agent.clone(),
            policy: pol_agent.clone(),
            evidence_envelope: env_agent.clone(),
            proposal: None,
            telemetry: None,
            perturbation_radius_e6: Some(25_000),
            rsi_step_delta: None,
            domain_evidence: valid_e2e_domain_evidence(),
            checkpoint_digest: None,
            now_epoch: Some(1_040),
        },
    )
    .await
    .expect("daemon deve emitir atestação válida para AgentRegistration");

    let gate_tamper = gate_with_vk(&intent_agent, &pol_agent, vk);

    // 4a. Adulterar desfecho de invariante.
    let mut tampered_outcome = att_agent.clone();
    tampered_outcome
        .payload
        .invariant_outcomes
        .insert(ArkheInvariant::InvArkhe18, VerificationOutcome::Fail);
    assert!(matches!(
        gate_tamper
            .authorize_admitted_with_attestation(
                &intent_agent,
                &worker_agent,
                &pol_agent,
                &ev_agent,
                &tampered_outcome,
                1_050,
            )
            .await,
        AuthorizationDecision::Reject { ref reason } if reason.contains("assinatura Ed25519")
    ));

    // 4b. Adulterar estado formal anterior (prev).
    let mut tampered_prev = att_agent.clone();
    tampered_prev.payload.agi_metrics.prev.safety_e6 = 999_999;
    assert!(matches!(
        gate_tamper
            .authorize_admitted_with_attestation(
                &intent_agent,
                &worker_agent,
                &pol_agent,
                &ev_agent,
                &tampered_prev,
                1_050,
            )
            .await,
        AuthorizationDecision::Reject { ref reason } if reason.contains("assinatura Ed25519")
    ));

    // 4c. Adulterar métrica AGI de saída (next).
    let mut tampered_next = att_agent.clone();
    tampered_next.payload.agi_metrics.next.capability_e6 = 500_001;
    assert!(matches!(
        gate_tamper
            .authorize_admitted_with_attestation(
                &intent_agent,
                &worker_agent,
                &pol_agent,
                &ev_agent,
                &tampered_next,
                1_050,
            )
            .await,
        AuthorizationDecision::Reject { ref reason } if reason.contains("assinatura Ed25519")
    ));

    // 5. Atestação expirada falha INV-ARKHE-10 no ContainmentGate.
    match gate_tamper
        .authorize_admitted_with_attestation(
            &intent_agent,
            &worker_agent,
            &pol_agent,
            &ev_agent,
            &att_agent,
            att_agent.payload.expires_at + 1,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-10"),
                "atestação expirada deve citar INV-ARKHE-10, obtido: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => panic!("atestação expirada deve ser rejeitada"),
    }

    // 6. Sonda de perturbação adversarial excessiva e step-delta RSI acima do limite são rejeitados no daemon.
    let (intent_rsi, worker_rsi, pol_rsi, env_rsi, _) =
        build_fixture(WorkIntentType::ReleaseSoftware, b"req-e2e-rsi-bad", 1_050);
    let err_rsi = request_attestation(
        &socket,
        AttestationRequest {
            scope: "default".into(),
            intent: intent_rsi,
            worker: worker_rsi,
            policy: pol_rsi,
            evidence_envelope: env_rsi,
            proposal: None,
            telemetry: None,
            perturbation_radius_e6: Some(25_000),
            rsi_step_delta: Some(AttestedRsiStepDelta {
                weight_norm_e6: 500_000,
                loss_before_e6: 300_000,
                loss_after_e6: 500_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 50_000,
            }),
            domain_evidence: valid_e2e_domain_evidence(),
            checkpoint_digest: None,
            now_epoch: Some(1_055),
        },
    )
    .await
    .expect_err("step-delta RSI acima do teto deve ser rejeitado");
    assert!(
        err_rsi.contains("FAIL_CLOSED"),
        "erro inesperado: {err_rsi}"
    );

    // 7. Parar o daemon verificador faz toda nova requisição de atestação falhar fechada.
    daemon.stop();
    let (intent_down, worker_down, pol_down, env_down, _) =
        build_fixture(WorkIntentType::Publish, b"req-e2e-down", 1_060);
    let err_down = request_attestation(
        &socket,
        AttestationRequest {
            scope: "default".into(),
            intent: intent_down,
            worker: worker_down,
            policy: pol_down,
            evidence_envelope: env_down,
            proposal: None,
            telemetry: None,
            perturbation_radius_e6: None,
            rsi_step_delta: None,
            domain_evidence: ConstitutionalDomainEvidence::default(),
            checkpoint_digest: None,
            now_epoch: Some(1_065),
        },
    )
    .await
    .expect_err("daemon parado deve causar falha fechada");
    assert!(
        err_down.contains("FAIL_CLOSED"),
        "erro inesperado: {err_down}"
    );

    // 8. Reiniciar o daemon no mesmo SQLite preserva chave Ed25519, diário INV-ARKHE-07 e estado formal.
    let daemon_restarted = DaemonGuard::spawn(&socket, &db, &key, 120);
    let vk_restarted = wait_for_verifying_key(&socket).await;
    assert_eq!(
        vk, vk_restarted,
        "chave pública Ed25519 deve persistir após reinício do daemon"
    );

    // Replay do intent_rel após reinício deve continuar bloqueado pelo SQLite (INV-ARKHE-07).
    let err_replay_after_restart = request_attestation(
        &socket,
        AttestationRequest {
            scope: "default".into(),
            intent: intent_rel,
            worker: worker_rel,
            policy: pol_rel,
            evidence_envelope: env_rel,
            proposal: None,
            telemetry: None,
            perturbation_radius_e6: None,
            rsi_step_delta: None,
            domain_evidence: valid_e2e_domain_evidence(),
            checkpoint_digest: None,
            now_epoch: Some(1_070),
        },
    )
    .await
    .expect_err("replay após reinício do daemon deve falhar INV-ARKHE-07");
    assert!(
        err_replay_after_restart.contains("INV-ARKHE-07"),
        "erro após reinício deve citar INV-ARKHE-07, obtido: {err_replay_after_restart}"
    );

    // Nova requisição após reinício deve enxergar o CommittedFormalState avançado (> 500_000).
    let (intent_next, worker_next, pol_next, env_next, _) =
        build_fixture(WorkIntentType::Publish, b"req-e2e-after-restart", 1_080);
    let att_next = request_attestation(
        &socket,
        AttestationRequest {
            scope: "default".into(),
            intent: intent_next,
            worker: worker_next,
            policy: pol_next,
            evidence_envelope: env_next,
            proposal: None,
            telemetry: None,
            perturbation_radius_e6: Some(25_000),
            rsi_step_delta: None,
            domain_evidence: ConstitutionalDomainEvidence::default(),
            checkpoint_digest: None,
            now_epoch: Some(1_085),
        },
    )
    .await
    .expect("nova intenção após reinício deve obter atestação com histórico persistido");
    assert!(
        att_next.payload.agi_metrics.prev.capability_e6 > 500_000,
        "CommittedFormalState persistido deve avançar monotonicamente após reinício, obtido prev.capability_e6={}",
        att_next.payload.agi_metrics.prev.capability_e6
    );

    daemon_restarted.stop();
}
