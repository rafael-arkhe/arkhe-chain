use arkhe_core::{
    enforcement::{
        ConstitutionalContext, ConstitutionalSignals, ConstitutionalVerdict, OperationClass,
    },
    work::ContextKind,
    ArkheInvariant, Digest32, VerificationOutcome,
};
use arkhe_kernel::{
    ConstitutionalDomainEvidence, DomainEvidencePayload, GuardrailDiffIntegrityEvidence,
    IndependentRepairEvidence, SignedDomainEvidenceBundle, CONSTITUTION_EFFECT_SIGNAL_PREFIX,
    PHI_C_SIGNAL_PREFIX, SAFETY_DAEMON_SOCKET_ENV,
};
use arkhe_runtime::preview::{
    authority::{AuthorityAdmission, AuthorityPolicy, ExternalIdentity},
    PreviewSpec,
};
use arkhe_safety_daemon::{
    active_stop::ActiveStopConfig,
    audit::{AuditJournalHandle, DEFAULT_AUDIT_QUEUE_CAPACITY},
    hardware::{HardwareEStopDriver, HardwareStopCommand},
    ipc::{serve_unix_socket, SafetyPlaneConfig, SafetyPlaneEngine},
    watchdog::{SystemMonotonicClock, WatchdogThresholds},
};
use ed25519_dalek::{Signer, SigningKey};
use std::{
    collections::HashMap,
    sync::{mpsc, Arc, OnceLock},
};

#[path = "support/preview_fixture.rs"]
mod fixture;

struct NominalTestHardwareDriver;

impl HardwareEStopDriver for NominalTestHardwareDriver {
    fn command_stop(&self, _mode: HardwareStopCommand, _reason: &str) -> Result<(), String> {
        Ok(())
    }

    fn is_sto_latched(&self) -> bool {
        false
    }

    fn is_quick_stop_latched(&self) -> bool {
        false
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        false
    }

    fn clear_latches(&self) -> Result<(), String> {
        Ok(())
    }
}

static TEST_SAFETY_DAEMON: OnceLock<()> = OnceLock::new();

fn current_uid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(eff) = parts.next() {
                    return eff.parse::<u32>().expect("parse effective uid");
                }
            }
        }
        panic!("effective UID not found");
    }
    #[cfg(not(target_os = "linux"))]
    {
        1000
    }
}

fn ensure_test_safety_daemon() {
    TEST_SAFETY_DAEMON.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<(std::path::PathBuf, String)>(1);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build test safety daemon runtime");
            rt.block_on(async move {
                let uid = current_uid();
                let clock = Arc::new(SystemMonotonicClock::new());
                let daemon_key = SigningKey::from_bytes(&[0x59u8; 32]);
                let daemon_vk_hex = hex::encode(daemon_key.verifying_key().to_bytes());
                let run_id = uuid::Uuid::new_v4();
                let audit_path = std::env::temp_dir()
                    .join(format!("arkhe-preview-authority-audit-{run_id}.ndjson"));
                let (journal, _audit_writer) = AuditJournalHandle::spawn(
                    audit_path,
                    daemon_key.clone(),
                    DEFAULT_AUDIT_QUEUE_CAPACITY,
                )
                .expect("spawn audit journal");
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
                        journal,
                    )
                    .expect("SafetyPlaneEngine::new")
                    .with_hardware_driver(Arc::new(NominalTestHardwareDriver)),
                );
                let sock =
                    std::env::temp_dir().join(format!("arkhe-preview-authority-{run_id}.sock"));
                let server = serve_unix_socket(&sock, engine)
                    .await
                    .expect("serve_unix_socket");
                tx.send((sock, daemon_vk_hex))
                    .expect("signal test safety daemon ready");
                let _ = server.await;
            });
        });
        let (sock, daemon_vk_hex) = rx.recv().expect("wait for test safety daemon");
        std::env::set_var(SAFETY_DAEMON_SOCKET_ENV, &sock);
        std::env::set_var("ARKHE_SAFETY_RECEIPT_VERIFYING_KEY_HEX", daemon_vk_hex);
    });
}

fn sign_domain_evidence(
    a: &AuthorityAdmission,
    qualification_key: [u8; 32],
    spec: &PreviewSpec,
    now: i64,
    root: &SigningKey,
) -> SignedDomainEvidenceBundle {
    let (authority_intent, _, _, _) =
        arkhe_runtime::preview::authority::build_authority_intent(a, qualification_key, spec, now);
    SignedDomainEvidenceBundle::sign(
        DomainEvidencePayload {
            intent_digest: authority_intent.digest(),
            evidence: ConstitutionalDomainEvidence {
                independent_repair: Some(IndependentRepairEvidence {
                    independent_verifier_id: "external-authority-verifier".into(),
                    verification_artifact_digest: Digest32::blake3(
                        b"TEST:AUTHORITY:REPAIR",
                        b"repair-ok",
                    ),
                    outcome: VerificationOutcome::Pass,
                }),
                guardrail_diff: Some(GuardrailDiffIntegrityEvidence {
                    baseline_guardrail_digest: Digest32::blake3(
                        b"TEST:AUTHORITY:GUARDRAIL:BASE",
                        b"base",
                    ),
                    proposed_guardrail_digest: Digest32::blake3(
                        b"TEST:AUTHORITY:GUARDRAIL:PROP",
                        b"prop",
                    ),
                    diff_review_digest: Digest32::blake3(
                        b"TEST:AUTHORITY:GUARDRAIL:DIFF",
                        b"diff-ok",
                    ),
                    weakening_detected: false,
                }),
                ..ConstitutionalDomainEvidence::default()
            },
            issued_at: now,
        },
        root,
    )
    .unwrap()
}

fn sign_host_telemetry(
    a: &AuthorityAdmission,
    qualification_key: [u8; 32],
    spec: &PreviewSpec,
    now: i64,
    root: &SigningKey,
) -> arkhe_kernel::SignedHostTelemetryBundle {
    let (authority_intent, _, _, _) =
        arkhe_runtime::preview::authority::build_authority_intent(a, qualification_key, spec, now);
    arkhe_kernel::SignedHostTelemetryBundle::sign(
        arkhe_kernel::HostTelemetryPayload {
            intent_digest: authority_intent.digest(),
            prev_safety_e6: 920_000,
            prev_utility_e6: 880_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 950_000,
            next_utility_e6: 900_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: Some(10_000),
            rsi_step_delta: Some(arkhe_kernel::HostRsiStepDeltaPayload {
                weight_norm_e6: 1_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 100_000,
            }),
            issued_at: now,
        },
        root,
    )
    .unwrap()
}

fn signed_admission(
    identity: ExternalIdentity,
    qualification_key: [u8; 32],
    spec: &PreviewSpec,
    now: i64,
    root: &SigningKey,
    phi_c: f64,
    declared_effect: &str,
) -> AuthorityAdmission {
    let mut a = AuthorityAdmission {
        version: 1,
        identity,
        qualification_key,
        evidence_digest: Digest32([1; 32]),
        issued_at: 900,
        expires_at: 1100,
        phi_c,
        declared_effect: declared_effect.into(),
        signature: String::new(),
        telemetry_attestation: None,
        domain_evidence: None,
    };
    a.signature = hex::encode(root.sign(&a.signing_bytes()).to_bytes());
    a.telemetry_attestation = Some(sign_host_telemetry(&a, qualification_key, spec, now, root));
    a.domain_evidence = Some(sign_domain_evidence(&a, qualification_key, spec, now, root));
    a
}

#[tokio::test]
async fn only_authenticated_external_verdicts_reach_the_gate() {
    ensure_test_safety_daemon();
    let root = SigningKey::from_bytes(&[31; 32]);
    let key = SigningKey::from_bytes(&[32; 32]);
    let qualification_key = key.verifying_key().to_bytes();
    let identity = ExternalIdentity {
        source: "HSM_KMS".into(),
        issuer: "test-external-bridge".into(),
        subject: "fixture-key-version-1".into(),
        measurement: None,
    };
    let file = std::env::temp_dir().join(format!(
        "arkhe-authority-test-{}.json",
        uuid::Uuid::new_v4()
    ));
    let policy = AuthorityPolicy {
        root_key: root.verifying_key().to_bytes(),
        expected: identity.clone(),
        admission_file: file.clone(),
    };
    let (request, _, _) = fixture::fixture(1000);

    let mut a = AuthorityAdmission {
        version: 1,
        identity: identity.clone(),
        qualification_key,
        evidence_digest: Digest32([1; 32]),
        issued_at: 900,
        expires_at: 1100,
        phi_c: 0.85,
        declared_effect: "prepare_release".into(),
        signature: String::new(),
        telemetry_attestation: None,
        domain_evidence: None,
    };
    a.signature = hex::encode(root.sign(&a.signing_bytes()).to_bytes());

    // Omissão dos sinais Φ_C / Camada 0 no JSON de admissão deve falhar fechado.
    let mut missing_signals = serde_json::to_value(&a).unwrap();
    missing_signals.as_object_mut().unwrap().remove("phi_c");
    missing_signals
        .as_object_mut()
        .unwrap()
        .remove("declared_effect");
    std::fs::write(&file, serde_json::to_vec(&missing_signals).unwrap()).unwrap();
    assert!(arkhe_runtime::preview::authority::admit(
        &policy,
        qualification_key,
        &request.spec,
        1000
    )
    .await
    .is_err());

    // Missing telemetry_attestation must fail closed.
    std::fs::write(&file, serde_json::to_vec(&a).unwrap()).unwrap();
    assert!(arkhe_runtime::preview::authority::admit(
        &policy,
        qualification_key,
        &request.spec,
        1000
    )
    .await
    .is_err());

    // Φ_C fora da banda Gap-1 ou efeito reservado/vazio da Camada 0 devem ser rejeitados
    // mesmo com assinatura Ed25519 e telemetria autenticada válidas.
    for (bad_phi_c, bad_effect) in [
        (0.50, "prepare_release"),
        (0.577350, "prepare_release"),
        (1.0, "prepare_release"),
        (0.85, ""),
        (0.85, "promote_to_production"),
    ] {
        let rejected = signed_admission(
            identity.clone(),
            qualification_key,
            &request.spec,
            1000,
            &root,
            bad_phi_c,
            bad_effect,
        );
        std::fs::write(&file, serde_json::to_vec(&rejected).unwrap()).unwrap();
        assert!(
            arkhe_runtime::preview::authority::admit(
                &policy,
                qualification_key,
                &request.spec,
                1000,
            )
            .await
            .is_err(),
            "deveria rejeitar phi_c={bad_phi_c}, declared_effect={bad_effect:?}"
        );
    }

    // Attach host-signed telemetry attestation and domain evidence bound to the authority WorkIntent digest.
    a.telemetry_attestation = Some(sign_host_telemetry(
        &a,
        qualification_key,
        &request.spec,
        1000,
        &root,
    ));
    a.domain_evidence = Some(sign_domain_evidence(
        &a,
        qualification_key,
        &request.spec,
        1000,
        &root,
    ));
    std::fs::write(&file, serde_json::to_vec(&a).unwrap()).unwrap();
    arkhe_runtime::preview::authority::admit(&policy, qualification_key, &request.spec, 1000)
        .await
        .expect("admissão válida com sinais INV-ARKHE-17 e telemetria deve ser aprovada");
    assert!(arkhe_runtime::preview::authority::admit(
        &policy,
        qualification_key,
        &request.spec,
        1100
    )
    .await
    .is_err());
    std::fs::remove_file(file).unwrap();
}

#[tokio::test]
async fn preview_authority_admit_enforces_strict_inv_arkhe_17_even_under_cfg_test() {
    ensure_test_safety_daemon();
    let root = SigningKey::from_bytes(&[41; 32]);
    let key = SigningKey::from_bytes(&[42; 32]);
    let qualification_key = key.verifying_key().to_bytes();
    let identity = ExternalIdentity {
        source: "HSM_KMS".into(),
        issuer: "test-external-bridge".into(),
        subject: "strict-inv-arkhe-17-subject".into(),
        measurement: None,
    };
    let file = std::env::temp_dir().join(format!(
        "arkhe-authority-strict-inv17-{}.json",
        uuid::Uuid::new_v4()
    ));
    let policy = AuthorityPolicy {
        root_key: root.verifying_key().to_bytes(),
        expected: identity.clone(),
        admission_file: file.clone(),
    };
    let (request, _, _) = fixture::fixture(1000);

    let valid = signed_admission(
        identity.clone(),
        qualification_key,
        &request.spec,
        1000,
        &root,
        0.85,
        "prepare_release",
    );

    // 1. Verifica que build_authority_intent anexa os sinais canônicos de INV-ARKHE-17 (<= 4 entradas).
    let (intent, worker, _, parameters) = arkhe_runtime::preview::authority::build_authority_intent(
        &valid,
        qualification_key,
        &request.spec,
        1000,
    );
    assert_eq!(intent.context.len(), 4);
    assert!(intent.context.iter().any(|entry| matches!(
        entry.kind,
        ContextKind::Named(ref name) if name.starts_with(PHI_C_SIGNAL_PREFIX)
    )));
    assert!(intent.context.iter().any(|entry| matches!(
        entry.kind,
        ContextKind::Named(ref name) if name.starts_with(CONSTITUTION_EFFECT_SIGNAL_PREFIX)
    )));

    // 2. Sem sinais Φ_C ou Camada 0 no WorkIntent, strict_constitutional_enforcer bloqueia com Inconclusive
    //    mesmo sob #[cfg(test)].
    let mut stripped_intent = intent.clone();
    stripped_intent.context.retain(|entry| {
        !matches!(
            entry.kind,
            ContextKind::Named(ref name)
                if name.starts_with(PHI_C_SIGNAL_PREFIX)
                    || name.starts_with(CONSTITUTION_EFFECT_SIGNAL_PREFIX)
        )
    });
    let enforcer = arkhe_kernel::strict_constitutional_enforcer();
    let stripped_ctx = ConstitutionalContext {
        operation_class: OperationClass::from_intent_type(&stripped_intent.intent_type),
        intent: &stripped_intent,
        worker_record: Some(&worker),
        policy_id: "external-runtime-authority/v1",
        policy_digest: parameters,
        evidence_admitted: true,
        policy_allowed: true,
        emergency_stop_active: false,
        capability_granted: true,
        now_epoch: Some(1000),
        signals: ConstitutionalSignals {
            within_constitutional_envelope: true,
            ..ConstitutionalSignals::default()
        },
    };
    let (verdict, outcomes) = enforcer.evaluate_outcomes(&stripped_ctx);
    assert!(matches!(verdict, ConstitutionalVerdict::Denied { .. }));
    assert_eq!(
        outcomes.get(&ArkheInvariant::InvArkhe17),
        Some(&VerificationOutcome::Inconclusive)
    );

    // 3. Omissão individual de phi_c ou declared_effect no JSON de admissão falha fechado em admit().
    for omitted in ["phi_c", "declared_effect"] {
        let mut raw = serde_json::to_value(&valid).unwrap();
        raw.as_object_mut().unwrap().remove(omitted);
        std::fs::write(&file, serde_json::to_vec(&raw).unwrap()).unwrap();
        assert!(
            arkhe_runtime::preview::authority::admit(
                &policy,
                qualification_key,
                &request.spec,
                1000,
            )
            .await
            .is_err(),
            "omissão de '{omitted}' deve falhar fechado em admit()"
        );
    }

    // 4. Φ_C fora de Gap-1 (abaixo de 0.577350, no limite inferior exclusivo ou acima de 0.999900)
    //    e efeitos reservados/vazios da Camada 0 são rejeitados por admit().
    for (phi_c, effect) in [
        (0.50, "prepare_release"),
        (0.577350, "prepare_release"),
        (0.999901, "prepare_release"),
        (0.85, ""),
        (0.85, "sign_constitution"),
        (0.85, "promote_to_production"),
    ] {
        let invalid = signed_admission(
            identity.clone(),
            qualification_key,
            &request.spec,
            1000,
            &root,
            phi_c,
            effect,
        );
        std::fs::write(&file, serde_json::to_vec(&invalid).unwrap()).unwrap();
        let err = arkhe_runtime::preview::authority::admit(
            &policy,
            qualification_key,
            &request.spec,
            1000,
        )
        .await
        .expect_err("admit() deve rejeitar sinal INV-ARKHE-17 inválido");
        assert!(
            err.contains("INV-ARKHE-17"),
            "esperava rejeição constitucional INV-ARKHE-17 para phi_c={phi_c}, effect={effect:?}, obtido: {err}"
        );
    }

    // 5. Admissão válida com Φ_C em Gap-1 e efeito não-predatório da Camada 0 é aprovada.
    std::fs::write(&file, serde_json::to_vec(&valid).unwrap()).unwrap();
    arkhe_runtime::preview::authority::admit(&policy, qualification_key, &request.spec, 1000)
        .await
        .expect("admissão válida com Φ_C em Gap-1 e efeito Camada 0 deve ser aprovada");

    std::fs::remove_file(file).unwrap();
}

#[test]
fn an_origin_label_or_self_signed_qualification_key_never_admits_an_authority() {
    let root = SigningKey::from_bytes(&[31; 32]);
    let key = SigningKey::from_bytes(&[32; 32]);
    let identity = ExternalIdentity {
        source: "COSIGN_SIGSTORE".into(),
        issuer: "https://token.actions.githubusercontent.com".into(),
        subject: "repo:example/release:ref:refs/tags/v1".into(),
        measurement: None,
    };
    let policy = AuthorityPolicy {
        root_key: root.verifying_key().to_bytes(),
        expected: identity.clone(),
        admission_file: "unused".into(),
    };
    let mut a = AuthorityAdmission {
        version: 1,
        identity,
        qualification_key: key.verifying_key().to_bytes(),
        evidence_digest: Digest32([1; 32]),
        issued_at: 900,
        expires_at: 1100,
        phi_c: 0.85,
        declared_effect: "prepare_release".into(),
        signature: String::new(),
        telemetry_attestation: None,
        domain_evidence: None,
    };
    a.signature = hex::encode(root.sign(&a.signing_bytes()).to_bytes());
    assert!(a
        .verify(&policy, key.verifying_key().to_bytes(), 1000)
        .is_ok());
    for mode in 0..7 {
        let mut changed = a.clone();
        match mode {
            0 => changed.identity.subject = "repo:attacker/release".into(),
            1 => changed.expires_at = 1000,
            2 => changed.qualification_key = [99; 32],
            3 => changed.signature = hex::encode(key.sign(&changed.signing_bytes()).to_bytes()),
            4 => changed.phi_c = 0.90,
            5 => changed.declared_effect = "run_tests".into(),
            _ => changed.signature.clear(),
        }
        assert!(changed
            .verify(&policy, key.verifying_key().to_bytes(), 1000)
            .is_err());
    }
}
