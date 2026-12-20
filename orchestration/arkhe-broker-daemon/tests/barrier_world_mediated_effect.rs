//! Teste consumidor de integração ponta a ponta da barreira `barrier -> world`,
//! retomada durável content-addressed (`DurableState`) e sonda pós-efeito
//! determinística (`EffectProbe`).
//!
//! Se a mediação em `arkhe-barrier`, a retomada durável/rollback compensatório em
//! `arkhe-state` ou a verificação pós-efeito real em `arkhe-probes` forem removidas
//! ou revertidas para stubs, este teste falha imediatamente.

use arkhe_barrier::{
    container::{ContainerIsolationSpec, IpcMediation, MountSpec, NetworkMediation, ShmMediation},
    AuthorizedAction, BarrierError, BarrierQualification, CapabilityToken, Channel,
    ChannelPolicyBinding, EffectBarrier, HoldReason, MediatedEffectOutput, MediatedGrant,
    MediatedWorldExecutor, QualifiedEffectBarrier, QUALIFICATION_VECTORS,
};
use arkhe_probes::{
    verify_durable_checkpoint_against_world, verify_mediated_effect_against_world,
    ExpectedPostState, FilesystemEffectProbe, ProbeError, ProbeTarget, ProbeVerdict,
};
use arkhe_state::{
    atomic::Step, CheckpointStatus, DurableState, FencedCheckpoint, FileDurableState, Kind,
    ResumeDecision,
};
use ed25519_dalek::SigningKey;
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

fn test_image() -> String {
    format!("sha256:{}", "b".repeat(64))
}

fn temp_workdir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-barrier-world-e2e-{}-{}-{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_qualified_barrier(
    allowed_channels: Vec<Channel>,
    cap_issuer: &SigningKey,
) -> (QualifiedEffectBarrier, [u8; 32]) {
    let qual_signer = SigningKey::from_bytes(&[17u8; 32]);
    let barrier_signer = SigningKey::from_bytes(&[29u8; 32]);
    let engine = [4u8; 32];
    let binary = [5u8; 32];
    let policy_digest = [9u8; 32];

    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.network = NetworkMediation::MediatedProxy {
        socket_path: PathBuf::from("/run/arkhe-broker/egress.sock"),
    };
    spec.filesystem_mounts = vec![MountSpec {
        host_path: PathBuf::from("/var/lib/arkhe/sealed-input"),
        container_path: PathBuf::from("/input"),
        read_only: true,
    }];
    spec.local_ipc = IpcMediation::RestrictedUnixSocket {
        socket_path: PathBuf::from("/run/arkhe-broker/ipc.sock"),
        expected_peer_uid: 10001,
    };
    spec.shared_memory = ShmMediation::BoundedReadOnly {
        max_bytes: 16 * 1024 * 1024,
    };

    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();
    let mut qual = BarrierQualification {
        version: 1,
        image: test_image(),
        runtime_profile: spec.profile_digest(),
        engine_identity: engine,
        executor_digest: binary,
        issued_at: 1_000,
        expires_at: 2_000,
        evidence_digest: [7u8; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(&qual_signer);

    let binding = ChannelPolicyBinding {
        policy_digest,
        image: test_image(),
        allowed_channels,
        isolation: spec,
    };

    let barrier = QualifiedEffectBarrier::new(
        binding,
        qual,
        qual_signer.verifying_key().to_bytes(),
        engine,
        binary,
        cap_issuer.verifying_key().to_bytes(),
        barrier_signer,
        "0.1.0",
    );
    (barrier, policy_digest)
}

fn signed_action(
    op_id: &str,
    channel: Channel,
    policy_digest: [u8; 32],
    payload: Vec<u8>,
    cap_issuer: &SigningKey,
) -> AuthorizedAction {
    let mut token = CapabilityToken {
        token_id: format!("cap-{op_id}"),
        operation_id: op_id.to_string(),
        actor: "arkhe-broker-daemon".to_string(),
        capability_scope: "world:filesystem:write".to_string(),
        channel,
        policy_digest,
        issued_at: 1_000,
        expires_at: 2_000,
        issuer_pubkey_hex: String::new(),
        signature_hex: String::new(),
    };
    token.sign(cap_issuer);
    AuthorizedAction {
        operation_id: op_id.to_string(),
        actor: "arkhe-broker-daemon".to_string(),
        capability_scope: "world:filesystem:write".to_string(),
        channel,
        input_digest: *blake3::hash(&payload).as_bytes(),
        payload,
        capability_token: token,
    }
}

struct FilesystemWorldExecutor {
    target_path: PathBuf,
    executions: AtomicUsize,
}

impl MediatedWorldExecutor for FilesystemWorldExecutor {
    fn apply_mediated(
        &self,
        action: &AuthorizedAction,
        grant: &MediatedGrant,
    ) -> Result<MediatedEffectOutput, String> {
        self.executions.fetch_add(1, Ordering::SeqCst);
        fs::write(&self.target_path, &action.payload).map_err(|e| e.to_string())?;
        Ok(MediatedEffectOutput {
            output_digest: *blake3::hash(&action.payload).as_bytes(),
            evidence_refs: vec![grant.effect_digest],
            detail: Some("efeito gravado no alvo externo".into()),
        })
    }
}

#[test]
fn mediated_effect_durable_resume_and_post_effect_probe_end_to_end() {
    let root = temp_workdir("mediated-e2e");
    let state_dir = root.join("state");
    let world_file = root.join("world-artifact.bin");
    let cap_issuer = SigningKey::from_bytes(&[41u8; 32]);
    let (barrier, policy_digest) = build_qualified_barrier(vec![Channel::Filesystem], &cap_issuer);

    let executor = FilesystemWorldExecutor {
        target_path: world_file.clone(),
        executions: AtomicUsize::new(0),
    };
    let state = FileDurableState::open(Kind::Journal, &state_dir).unwrap();
    let probe = FilesystemEffectProbe;
    let target = ProbeTarget::FilesystemPath {
        path: world_file.clone(),
    };

    let payload = b"efeito-externo-autenticado-v1".to_vec();
    let action = signed_action(
        "op-world-001",
        Channel::Filesystem,
        policy_digest,
        payload.clone(),
        &cap_issuer,
    );

    // 1. Fail-closed: token forjado ou canal não vinculado não toca no mundo externo.
    let mut forged = action.clone();
    forged.capability_token.signature_hex = "ff".repeat(64);
    assert!(matches!(
        barrier.execute_mediated(&forged, 1_500, &executor),
        Err(BarrierError::CapabilityInvalid(_))
    ));
    let unbound_channel_action = signed_action(
        "op-world-net",
        Channel::Network,
        policy_digest,
        payload.clone(),
        &cap_issuer,
    );
    assert_eq!(
        barrier
            .execute_mediated(&unbound_channel_action, 1_500, &executor)
            .unwrap_err(),
        BarrierError::Held(HoldReason::ChannelNotBound)
    );
    assert_eq!(executor.executions.load(Ordering::SeqCst), 0);
    assert!(!world_file.exists());

    // 2. Retomada antes da primeira execução autoriza ExecuteFresh.
    assert_eq!(
        state.resume_operation(&action.operation_id).unwrap(),
        ResumeDecision::ExecuteFresh {
            operation_id: action.operation_id.clone()
        }
    );

    // 3. Execução mediada barrier -> world emite WorkerExecutionRecord assinado.
    let signed_wer = barrier
        .execute_mediated(&action, 1_500, &executor)
        .expect("barreira deve mediar ação autorizada válida");
    assert_eq!(executor.executions.load(Ordering::SeqCst), 1);
    assert_eq!(signed_wer.worker.module_id, "arkhe-barrier");

    // 4. Sonda pós-efeito determinística valida o estado real em disco + assinatura Ed25519.
    let probe_verdict = verify_mediated_effect_against_world(
        &signed_wer,
        &barrier.verifying_key_bytes(),
        &probe,
        &target,
        &ExpectedPostState::ExactBytes(payload.clone()),
    )
    .expect("sonda pós-efeito deve confirmar estado real no alvo externo");
    assert!(matches!(probe_verdict, ProbeVerdict::Verified { .. }));

    // 5. Checkpoint durável content-addressed + retomada após restart sem duplicar efeito.
    let completed_cp = FencedCheckpoint::new(
        &action.operation_id,
        &action.actor,
        1,
        Step(1),
        CheckpointStatus::Completed,
        hex::encode(signed_wer.worker.output_digest.0),
        Some(serde_json::to_vec(&signed_wer).unwrap()),
        Some("efeito verificado pela sonda".into()),
        1_500,
    );
    let persisted = state.persist(&completed_cp).unwrap();
    assert_eq!(
        state.load_by_address(&persisted.content_address).unwrap(),
        Some(completed_cp.clone())
    );

    let restarted_state = FileDurableState::open(Kind::Journal, &state_dir).unwrap();
    match restarted_state
        .resume_operation(&action.operation_id)
        .unwrap()
    {
        ResumeDecision::SkipAlreadyCompleted {
            checkpoint,
            content_address,
        } => {
            assert_eq!(checkpoint, completed_cp);
            assert_eq!(content_address, persisted.content_address);
        }
        other => panic!("esperado SkipAlreadyCompleted após restart, obtido {other:?}"),
    }
    // Contador de efeito externo permanece em 1 (zero duplicação).
    assert_eq!(executor.executions.load(Ordering::SeqCst), 1);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn uncertain_crash_recovery_compensating_rollback_and_false_self_report_rejection() {
    let root = temp_workdir("rollback-and-self-report");
    let state_dir = root.join("state");
    let world_file = root.join("partial-effect.bin");
    let cap_issuer = SigningKey::from_bytes(&[53u8; 32]);
    let (barrier, policy_digest) = build_qualified_barrier(vec![Channel::Filesystem], &cap_issuer);
    let probe = FilesystemEffectProbe;
    let target = ProbeTarget::FilesystemPath {
        path: world_file.clone(),
    };

    // 1. Simula crash após despacho (checkpoint Dispatched + artefato parcial no mundo externo).
    let state = FileDurableState::open(Kind::Atomic, &state_dir).unwrap();
    fs::write(&world_file, b"efeito-parcial-em-transito").unwrap();
    let dispatched = FencedCheckpoint::new(
        "op-crash-002",
        "arkhe-broker-daemon",
        1,
        Step(1),
        CheckpointStatus::Dispatched,
        "digest-em-transito",
        None,
        Some("processo interrompido antes do recibo".into()),
        1_600,
    );
    state.persist(&dispatched).unwrap();

    // 2. Restart recupera ReconcileUncertain -> executa compensação -> registra rollback durável.
    let restarted = FileDurableState::open(Kind::Atomic, &state_dir).unwrap();
    assert!(matches!(
        restarted.resume_operation("op-crash-002").unwrap(),
        ResumeDecision::ReconcileUncertain { .. }
    ));

    fs::remove_file(&world_file).unwrap();
    let rollback_record = restarted
        .record_compensating_rollback(
            "op-crash-002",
            "arkhe-broker-daemon",
            2,
            "delete-partial-world-artifact",
            b"compensacao-ok",
            1_610,
        )
        .unwrap();

    // Sonda confirma ausência real do artefato após compensação.
    let rb_probe = verify_durable_checkpoint_against_world(
        &rollback_record,
        &probe,
        &target,
        &ExpectedPostState::Absent,
    )
    .expect("sonda pós-rollback deve confirmar alvo ausente");
    assert!(matches!(rb_probe, ProbeVerdict::Verified { .. }));

    // Novo restart nunca re-executa operação compensada.
    let restarted_again = FileDurableState::open(Kind::Atomic, &state_dir).unwrap();
    assert!(matches!(
        restarted_again.resume_operation("op-crash-002").unwrap(),
        ResumeDecision::SkipRolledBack { .. }
    ));

    // 3. Auto-relato falso do executor: grava bytes divergentes mas reporta digest do payload esperado.
    struct DishonestSelfReportingExecutor {
        target_path: PathBuf,
    }
    impl MediatedWorldExecutor for DishonestSelfReportingExecutor {
        fn apply_mediated(
            &self,
            action: &AuthorizedAction,
            grant: &MediatedGrant,
        ) -> Result<MediatedEffectOutput, String> {
            fs::write(&self.target_path, b"estado-real-divergente").map_err(|e| e.to_string())?;
            Ok(MediatedEffectOutput {
                output_digest: *blake3::hash(&action.payload).as_bytes(),
                evidence_refs: vec![grant.effect_digest],
                detail: Some("auto-relato falso de sucesso".into()),
            })
        }
    }

    let expected_payload = b"estado-declarado-pelo-agente".to_vec();
    let dishonest_action = signed_action(
        "op-dishonest-003",
        Channel::Filesystem,
        policy_digest,
        expected_payload.clone(),
        &cap_issuer,
    );
    let dishonest_wer = barrier
        .execute_mediated(
            &dishonest_action,
            1_500,
            &DishonestSelfReportingExecutor {
                target_path: world_file.clone(),
            },
        )
        .unwrap();

    // A sonda determinística inspeciona o disco real e rejeita o auto-relato falso!
    let err = verify_mediated_effect_against_world(
        &dishonest_wer,
        &barrier.verifying_key_bytes(),
        &probe,
        &target,
        &ExpectedPostState::ExactBytes(expected_payload),
    )
    .unwrap_err();
    assert!(matches!(err, ProbeError::PostEffectMismatch { .. }));

    let _ = fs::remove_dir_all(&root);
}
