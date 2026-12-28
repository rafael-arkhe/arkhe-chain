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
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, AttestationIdentity, AttestationIpcCommand, AttestationRequest,
    AuthorIdentity, OcspFreshnessEnvelope, OcspRevocationStatus, ThirdPartyAttestationHeader,
};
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
    constitutional::{
        constitution_effect_signal_entry, constitutional_signal_entries, phi_c_signal_entry,
        CONSTITUTION_EFFECT_SIGNAL_PREFIX, PHI_C_SIGNAL_PREFIX,
    },
    kill_switch_model::EStopState,
    AuthorizationDecision, ContainmentGate, SignedConstitutionalAttestation,
};
use arkhe_safety_daemon::{
    active_stop::ActiveStopConfig,
    audit::{AuditJournalHandle, DEFAULT_AUDIT_QUEUE_CAPACITY},
    ipc::{serve_unix_socket, SafetyPlaneConfig, SafetyPlaneEngine},
    watchdog::{SystemMonotonicClock, WatchdogThresholds},
};
use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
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

fn current_uid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").expect("ler /proc/self/status");
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(eff) = parts.next() {
                    return eff.parse::<u32>().expect("UID efetivo válido");
                }
            }
        }
        panic!("UID efetivo não encontrado em /proc/self/status");
    }
    #[cfg(not(target_os = "linux"))]
    {
        1000
    }
}

struct SafetyDaemonGuard {
    socket: PathBuf,
    server: tokio::task::JoinHandle<()>,
    verifying_key: VerifyingKey,
    _audit_writer: Option<std::thread::JoinHandle<()>>,
}

impl SafetyDaemonGuard {
    async fn start(socket: &Path, audit_log: &Path) -> Self {
        let uid = current_uid();
        let clock = Arc::new(SystemMonotonicClock::new());
        let daemon_key = SigningKey::from_bytes(&[0x44u8; 32]);
        let verifying_key = daemon_key.verifying_key();
        let (audit_journal, audit_writer) = AuditJournalHandle::spawn(
            audit_log.to_path_buf(),
            daemon_key.clone(),
            DEFAULT_AUDIT_QUEUE_CAPACITY,
        )
        .expect("iniciar diário de auditoria do arkhe-safety-daemon");

        let engine = Arc::new(
            SafetyPlaneEngine::new(
                SafetyPlaneConfig {
                    arkhe_uids: vec![uid],
                    operator_uids: vec![],
                    limits: HashMap::new(),
                    initial_joints: vec![],
                    verifying_key: None,
                    watchdog_thresholds: WatchdogThresholds::default(),
                    active_stop_config: ActiveStopConfig::default(),
                    pinned_cpu: None,
                    capabilities: vec![],
                },
                clock,
                daemon_key,
                audit_journal,
            )
            .expect("inicializar SafetyPlaneEngine real"),
        );

        let server = serve_unix_socket(socket, engine)
            .await
            .expect("subir socket Unix real do arkhe-safety-daemon");

        Self {
            socket: socket.to_path_buf(),
            server,
            verifying_key,
            _audit_writer: Some(audit_writer),
        }
    }

    fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    fn stop(mut self) {
        self.server.abort();
        let _ = std::fs::remove_file(&self.socket);
        let _ = self._audit_writer.take();
    }
}

impl Drop for SafetyDaemonGuard {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_file(&self.socket);
    }
}

async fn send_safety_heartbeat(socket: &Path, seq: u64) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
    use tokio::net::UnixStream;

    let mut stream = UnixStream::connect(socket)
        .await
        .expect("conectar ao socket Unix do arkhe-safety-daemon");
    let payload = format!("{{\"command\":\"heartbeat\",\"seq\":{seq}}}\n");
    stream
        .write_all(payload.as_bytes())
        .await
        .expect("enviar heartbeat ao arkhe-safety-daemon");
    let mut reader = TokioBufReader::new(stream);
    let mut response_line = String::new();
    reader
        .read_line(&mut response_line)
        .await
        .expect("ler resposta de heartbeat do arkhe-safety-daemon");
    let resp: serde_json::Value =
        serde_json::from_str(response_line.trim()).expect("JSON válido na resposta do heartbeat");
    assert_eq!(
        resp.get("ok").and_then(|v| v.as_bool()),
        Some(true),
        "heartbeat inicial do arkhe-safety-daemon deve retornar ok=true, obtido: {resp}"
    );
    assert_eq!(
        resp.get("watchdog_stage").and_then(|v| v.as_str()),
        Some("NOMINAL"),
        "watchdog do arkhe-safety-daemon deve estar NOMINAL após heartbeat, obtido: {resp}"
    );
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
        formal_invariant_proof: None,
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
    let mut context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: source,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker_hash,
        },
    ];
    let declared_effect = match intent_type {
        WorkIntentType::AgentRegistration => "prepare_evidence_bundle",
        _ => "prepare_release",
    };
    context.extend(constitutional_signal_entries(0.85, declared_effect));
    let intent = WorkIntent {
        requested_by: "alice".into(),
        intent_type,
        target,
        parameters_digest: params,
        context,
        context_refs: vec![],
        request_identity: RequestIdentity::new(req_id),
        claimed_created_at,
    };
    let mut map = HashMap::new();
    map.insert(worker_hash, envelope.clone());
    (intent, worker, pol, envelope, MapEvidence(map))
}

fn gate_with_vk_unconfigured_safety(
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
}

fn gate_with_vk(
    intent: &WorkIntent,
    pol: &PolicyBinding,
    vk: VerifyingKey,
    safety_socket: &Path,
    safety_vk: VerifyingKey,
) -> ContainmentGate<AllowPolicy> {
    gate_with_vk_unconfigured_safety(intent, pol, vk).with_safety_plane_socket(
        safety_socket.to_path_buf(),
        Duration::from_secs(2),
        safety_vk,
    )
}

async fn request_attestation(
    socket: &Path,
    req: AttestationRequest,
) -> Result<SignedConstitutionalAttestation, String> {
    let author_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let replicator_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let author = AuthorIdentity::from_verifying_key("author-alice", &author_sk.verifying_key());
    let header = ThirdPartyAttestationHeader::sign_coi(
        author,
        "replicator-bob",
        &replicator_sk,
        req.intent.operation_id(),
        "Declaro ausência de conflito de interesse com o autor original.",
        req.now_epoch.unwrap_or(1_010),
    )
    .expect("assinar declaração de COI válida");
    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        socket,
        &AttestationIpcCommand::Attest {
            request: Box::new(req),
            third_party_header: Some(header),
            policy_version_digest,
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
    let safety_socket = tmp.path().join("safety.sock");
    let safety_audit_log = tmp.path().join("safety-audit.ndjson");

    let safety_daemon = SafetyDaemonGuard::start(&safety_socket, &safety_audit_log).await;
    let safety_vk = safety_daemon.verifying_key();
    send_safety_heartbeat(&safety_socket, 1).await;

    let daemon = DaemonGuard::spawn(&socket, &db, &key, 120);
    let vk = wait_for_verifying_key(&socket).await;

    // 1. Intenção protegida SEM atestação deve falhar fechada em authorize_admitted_with_metrics.
    let (intent_rel, worker_rel, pol_rel, env_rel, ev_rel) =
        build_fixture(WorkIntentType::ReleaseSoftware, b"req-e2e-release-1", 1_000);
    let gate_rel = gate_with_vk(&intent_rel, &pol_rel, vk, &safety_socket, safety_vk);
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
            identity: AttestationIdentity::Internal,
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
            now_epoch: Some(1_010),
            ocsp_freshness_envelope: Some(OcspFreshnessEnvelope {
                this_update_epoch: 1_000,
                next_update_epoch: 1_300,
                max_staleness_secs: 60,
                revocation_status: OcspRevocationStatus::Good,
            }),
            model_attestation: None,
            compute_metering_receipt: None,
            fab_concentration_snapshot: None,
        },
    )
    .await
    .expect("daemon deve emitir atestação válida para ReleaseSoftware");

    // 2a. ContainmentGate sem SafetyPlaneClient configurado deve continuar rejeitando fail-closed
    // mesmo diante de uma atestação Ed25519 válida emitida pelo daemon.
    let gate_without_safety_client = gate_with_vk_unconfigured_safety(&intent_rel, &pol_rel, vk);
    match gate_without_safety_client
        .authorize_admitted_with_attestation(
            &intent_rel,
            &worker_rel,
            &pol_rel,
            &ev_rel,
            &att_rel,
            1_020,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("safety plane unreachable (fail-closed)"),
                "ContainmentGate sem SafetyPlaneClient deve rejeitar fail-closed, obtido: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => {
            panic!("ContainmentGate sem SafetyPlaneClient jamais deve autorizar intenção");
        }
    }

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
            identity: AttestationIdentity::Internal,
            intent: intent_agent.clone(),
            worker: worker_agent.clone(),
            policy: pol_agent.clone(),
            evidence_envelope: env_agent.clone(),
            proposal: None,
            telemetry: None,
            perturbation_radius_e6: Some(25_000),
            rsi_step_delta: None,
            now_epoch: Some(1_040),
            ocsp_freshness_envelope: Some(OcspFreshnessEnvelope {
                this_update_epoch: 1_030,
                next_update_epoch: 1_330,
                max_staleness_secs: 60,
                revocation_status: OcspRevocationStatus::Good,
            }),
            model_attestation: None,
            compute_metering_receipt: None,
            fab_concentration_snapshot: None,
        },
    )
    .await
    .expect("daemon deve emitir atestação válida para AgentRegistration");

    let gate_tamper = gate_with_vk(&intent_agent, &pol_agent, vk, &safety_socket, safety_vk);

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
        AuthorizationDecision::Reject { ref reason } if reason.contains("assinatura Ed25519 da atestação inválida")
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
        AuthorizationDecision::Reject { ref reason } if reason.contains("assinatura Ed25519 da atestação inválida")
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
        AuthorizationDecision::Reject { ref reason } if reason.contains("assinatura Ed25519 da atestação inválida")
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
            identity: AttestationIdentity::Internal,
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
            now_epoch: Some(1_055),
            ocsp_freshness_envelope: Some(OcspFreshnessEnvelope {
                this_update_epoch: 1_050,
                next_update_epoch: 1_350,
                max_staleness_secs: 60,
                revocation_status: OcspRevocationStatus::Good,
            }),
            model_attestation: None,
            compute_metering_receipt: None,
            fab_concentration_snapshot: None,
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
            identity: AttestationIdentity::Internal,
            intent: intent_down,
            worker: worker_down,
            policy: pol_down,
            evidence_envelope: env_down,
            proposal: None,
            telemetry: None,
            perturbation_radius_e6: None,
            rsi_step_delta: None,
            now_epoch: Some(1_065),
            ocsp_freshness_envelope: Some(OcspFreshnessEnvelope {
                this_update_epoch: 1_060,
                next_update_epoch: 1_360,
                max_staleness_secs: 60,
                revocation_status: OcspRevocationStatus::Good,
            }),
            model_attestation: None,
            compute_metering_receipt: None,
            fab_concentration_snapshot: None,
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
            identity: AttestationIdentity::Internal,
            intent: intent_rel,
            worker: worker_rel,
            policy: pol_rel,
            evidence_envelope: env_rel,
            proposal: None,
            telemetry: None,
            perturbation_radius_e6: None,
            rsi_step_delta: None,
            now_epoch: Some(1_070),
            ocsp_freshness_envelope: Some(OcspFreshnessEnvelope {
                this_update_epoch: 1_065,
                next_update_epoch: 1_365,
                max_staleness_secs: 60,
                revocation_status: OcspRevocationStatus::Good,
            }),
            model_attestation: None,
            compute_metering_receipt: None,
            fab_concentration_snapshot: None,
        },
    )
    .await
    .expect_err("replay após reinício do daemon deve falhar INV-ARKHE-07");
    assert!(
        err_replay_after_restart.contains("INV-ARKHE-07"),
        "erro após reinício deve citar INV-ARKHE-07, obtido: {err_replay_after_restart}"
    );

    // Nova requisição após reinício deve enxergar o CommittedFormalState avançado (> 500_000).
    let (intent_next, worker_next, pol_next, env_next, ev_next) =
        build_fixture(WorkIntentType::Publish, b"req-e2e-after-restart", 1_080);
    let att_next = request_attestation(
        &socket,
        AttestationRequest {
            scope: "default".into(),
            identity: AttestationIdentity::Internal,
            intent: intent_next.clone(),
            worker: worker_next.clone(),
            policy: pol_next.clone(),
            evidence_envelope: env_next,
            proposal: None,
            telemetry: None,
            perturbation_radius_e6: Some(25_000),
            rsi_step_delta: None,
            now_epoch: Some(1_085),
            ocsp_freshness_envelope: Some(OcspFreshnessEnvelope {
                this_update_epoch: 1_080,
                next_update_epoch: 1_380,
                max_staleness_secs: 60,
                revocation_status: OcspRevocationStatus::Good,
            }),
            model_attestation: None,
            compute_metering_receipt: None,
            fab_concentration_snapshot: None,
        },
    )
    .await
    .expect("nova intenção após reinício deve obter atestação com histórico persistido");
    assert!(
        att_next.payload.agi_metrics.prev.capability_e6 > 500_000,
        "CommittedFormalState persistido deve avançar monotonicamente após reinício, obtido prev.capability_e6={}",
        att_next.payload.agi_metrics.prev.capability_e6
    );

    // 9. Parar o arkhe-safety-daemon faz o ContainmentGate falhar fechado mesmo com atestação válida.
    let gate_safety_down = gate_with_vk(&intent_next, &pol_next, vk, &safety_socket, safety_vk);
    safety_daemon.stop();
    match gate_safety_down
        .authorize_admitted_with_attestation(
            &intent_next,
            &worker_next,
            &pol_next,
            &ev_next,
            &att_next,
            1_090,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("safety plane unreachable (fail-closed)"),
                "indisponibilidade do plano de segurança deve falhar fechada, obtido: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => {
            panic!("ContainmentGate jamais deve autorizar com arkhe-safety-daemon parado");
        }
    }

    daemon_restarted.stop();
}

#[tokio::test]
async fn test_release_software_and_agent_registration_require_strict_phi_c_and_camada0_effect() {
    let tmp = TempDir::new().expect("tempdir");
    let socket = tmp.path().join("attestation-inv17.sock");
    let db = tmp.path().join("ledger-inv17.sqlite");
    let key = tmp.path().join("verifier-inv17.key");

    let daemon = DaemonGuard::spawn(&socket, &db, &key, 120);
    let _vk = wait_for_verifying_key(&socket).await;

    let make_request = |intent: WorkIntent,
                        worker: WorkerExecutionRecord,
                        policy: PolicyBinding,
                        evidence_envelope: EvidenceEnvelope,
                        now_epoch: i64| {
        AttestationRequest {
            scope: "default".into(),
            identity: AttestationIdentity::Internal,
            intent,
            worker,
            policy,
            evidence_envelope,
            proposal: None,
            telemetry: None,
            perturbation_radius_e6: Some(25_000),
            rsi_step_delta: None,
            now_epoch: Some(now_epoch),
            ocsp_freshness_envelope: Some(OcspFreshnessEnvelope {
                this_update_epoch: now_epoch - 5,
                next_update_epoch: now_epoch + 300,
                max_staleness_secs: 60,
                revocation_status: OcspRevocationStatus::Good,
            }),
            model_attestation: None,
            compute_metering_receipt: None,
            fab_concentration_snapshot: None,
        }
    };

    let strip_inv17_signals = |intent: &mut WorkIntent| {
        intent.context.retain(|entry| {
            !matches!(
                entry.kind,
                ContextKind::Named(ref name)
                    if name.starts_with(PHI_C_SIGNAL_PREFIX)
                        || name.starts_with(CONSTITUTION_EFFECT_SIGNAL_PREFIX)
            )
        });
    };

    for (op_label, intent_type, valid_effect, base_epoch) in [
        (
            "release_software",
            WorkIntentType::ReleaseSoftware,
            "prepare_release",
            1_010_i64,
        ),
        (
            "agent_registration",
            WorkIntentType::AgentRegistration,
            "prepare_evidence_bundle",
            1_030_i64,
        ),
    ] {
        // Casos negativos: omissão de sinais, Φ_C fora da banda Gap-1 / NaN, e efeito predatório/reservado.
        let negative_cases: Vec<(&str, Vec<ContextEntry>)> = vec![
            ("missing_both", vec![]),
            ("missing_effect", vec![phi_c_signal_entry(0.85)]),
            (
                "missing_phi_c",
                vec![constitution_effect_signal_entry(valid_effect)],
            ),
            (
                "phi_c_below_gap1",
                vec![
                    phi_c_signal_entry(0.50),
                    constitution_effect_signal_entry(valid_effect),
                ],
            ),
            (
                "phi_c_above_zeno_cutoff",
                vec![
                    phi_c_signal_entry(0.999950),
                    constitution_effect_signal_entry(valid_effect),
                ],
            ),
            (
                "phi_c_nan",
                vec![
                    ContextEntry {
                        kind: ContextKind::Named(format!("{PHI_C_SIGNAL_PREFIX}NaN")),
                        hash: Digest32::blake3(b"E2E:INV17:NAN", op_label.as_bytes()),
                    },
                    constitution_effect_signal_entry(valid_effect),
                ],
            ),
            (
                "predatory_effect",
                vec![
                    phi_c_signal_entry(0.85),
                    constitution_effect_signal_entry("bypass_constitution"),
                ],
            ),
            (
                "reserved_camada0_effect",
                vec![
                    phi_c_signal_entry(0.85),
                    constitution_effect_signal_entry("promote_to_production"),
                ],
            ),
        ];

        for (idx, (case_label, extra_signals)) in negative_cases.into_iter().enumerate() {
            let req_id = format!("req-inv17-{op_label}-{case_label}-{idx}");
            let (mut intent, worker, pol, env, _) =
                build_fixture(intent_type.clone(), req_id.as_bytes(), base_epoch - 5);
            strip_inv17_signals(&mut intent);
            intent.context.extend(extra_signals);

            let err =
                request_attestation(&socket, make_request(intent, worker, pol, env, base_epoch))
                    .await
                    .expect_err(&format!(
                        "{op_label}/{case_label} deve ser rejeitado fail-closed por INV-ARKHE-17"
                    ));
            assert!(
                err.contains("FAIL_CLOSED") && err.contains("INV-ARKHE-17"),
                "rejeição de {op_label}/{case_label} deve citar FAIL_CLOSED e INV-ARKHE-17, obtido: {err}"
            );
        }

        // Caso positivo: somente quando Φ_C (Gap-1) e efeito Camada 0 são ambos válidos.
        let ok_req_id = format!("req-inv17-{op_label}-valid");
        let (intent_ok, worker_ok, pol_ok, env_ok, _) =
            build_fixture(intent_type, ok_req_id.as_bytes(), base_epoch - 5);
        let att = request_attestation(
            &socket,
            make_request(intent_ok, worker_ok, pol_ok, env_ok, base_epoch),
        )
        .await
        .unwrap_or_else(|err| {
            panic!(
                "{op_label} com Φ_C válido e efeito Camada 0 permitido deve emitir SignedConstitutionalAttestation, obtido erro: {err}"
            )
        });
        assert_eq!(
            att.payload
                .invariant_outcomes
                .get(&ArkheInvariant::InvArkhe17),
            Some(&VerificationOutcome::Pass),
            "{op_label} deve registrar VerificationOutcome::Pass para INV-ARKHE-17"
        );
    }

    daemon.stop();
}

#[test]
fn f01_rejects_unknown_fields_in_attestation_ipc_response_and_persistence_proof() {
    use arkhe_attestation_daemon::{AttestationIpcResponse, DurablePersistenceProof};
    use serde_json::json;

    // 1. DurablePersistenceProof: controle positivo e rejeição fail-closed de campo desconhecido.
    let proof = DurablePersistenceProof {
        operation_id_hex: Digest32::blake3(b"IPC:F01:OP", b"op-1").to_hex(),
        mmr_root_hex: Digest32::blake3(b"IPC:F01:MMR", b"mmr-1").to_hex(),
        leaf_index: 7,
        policy_version_digest: Digest32::blake3(b"IPC:F01:POL", b"pol-1"),
    };
    let proof_val = serde_json::to_value(&proof).expect("serializar DurablePersistenceProof");
    let _: DurablePersistenceProof = serde_json::from_value(proof_val.clone())
        .expect("DurablePersistenceProof válido deve desserializar");

    let mut bad_proof = proof_val;
    bad_proof
        .as_object_mut()
        .unwrap()
        .insert("injected_f01".into(), json!(99));
    let err = serde_json::from_value::<DurablePersistenceProof>(bad_proof)
        .expect_err("F0.1 fail-closed: DurablePersistenceProof deve rejeitar campo desconhecido");
    assert!(
        err.to_string().contains("unknown field"),
        "erro em DurablePersistenceProof deve citar 'unknown field', obtido: {err}"
    );

    // 2. AttestationIpcResponse: controle positivo e rejeição fail-closed de campo desconhecido
    //    tanto na raiz quanto dentro de `persistence_proof`.
    let response = AttestationIpcResponse {
        ok: true,
        verifying_key_hex: Some("aa".repeat(32)),
        policy_version_digest: Some(proof.policy_version_digest),
        model_attestation_digest: None,
        attestation: None,
        persistence_proof: Some(proof),
        window_closing_alert: None,
        health: None,
        error_code: None,
        error: None,
    };
    let response_val = serde_json::to_value(&response).expect("serializar AttestationIpcResponse");
    let _: AttestationIpcResponse = serde_json::from_value(response_val.clone())
        .expect("AttestationIpcResponse válida deve desserializar");

    let mut bad_root = response_val.clone();
    bad_root
        .as_object_mut()
        .unwrap()
        .insert("injected_f01".into(), json!("bad"));
    let err_root = serde_json::from_value::<AttestationIpcResponse>(bad_root).expect_err(
        "F0.1 fail-closed: AttestationIpcResponse deve rejeitar campo desconhecido na raiz",
    );
    assert!(
        err_root.to_string().contains("unknown field"),
        "erro em AttestationIpcResponse deve citar 'unknown field', obtido: {err_root}"
    );

    let mut bad_nested = response_val;
    bad_nested["persistence_proof"]
        .as_object_mut()
        .unwrap()
        .insert("injected_f01".into(), json!("bad"));
    let err_nested = serde_json::from_value::<AttestationIpcResponse>(bad_nested).expect_err(
        "F0.1 fail-closed: AttestationIpcResponse deve rejeitar campo desconhecido em persistence_proof",
    );
    assert!(
        err_nested.to_string().contains("unknown field"),
        "erro em persistence_proof aninhado deve citar 'unknown field', obtido: {err_nested}"
    );
}
