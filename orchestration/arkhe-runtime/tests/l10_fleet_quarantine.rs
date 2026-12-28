//! Teste de integração consumidor em Rust para `QuarantineController` L10 (`IFleetQuarantine`),
//! `ShadowEvalVerdict` (Virtax/KVM air-gapped L8), gancho de revogação Seam S7 e
//! `EffectLedgerState` durável (`WalQuarantineLedgerStore`).

use arkhe_federation_proto::{MtlsMaterials, OodHoldState};
use arkhe_runtime::{
    effect_ledger::{EffectLedgerState, QuarantineLedgerStore},
    emergent_aggregator::EmergentPolicyBudget,
    federation::{
        derive_quarantine_ledger_path, DurabilityProfile, FederationConfig, FederationCoordinator,
        RegionalHubEndpoint, WalQuarantineLedgerStore, DEFAULT_CASCADE_REVOCATION_SLA_MS,
    },
    federation_pool::{EwmaHubHealthTracker, HubHealthTracker},
    fleet_quarantine::{
        CredentialIsolationManifest, DefaultCredentialIsolator, DiscreteVerdict,
        FleetQuarantineError, FleetQuarantineRequest, IFleetQuarantine, QuarantineController,
        SeamS7RevocationSignal, ShadowArtifactKind, ShadowPromotionRequest, VirtaxKvmEnvelope,
        MAX_QUARANTINE_EPOCH_FRACTION_E6, VIRTAX_KVM_REQUIRED_NETWORK_MODE,
    },
};
use ed25519_dalek::SigningKey;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn sample_hex_64(byte: u8) -> String {
    hex::encode([byte; 32])
}

fn nominal_envelope(epoch_id: u64) -> VirtaxKvmEnvelope {
    VirtaxKvmEnvelope {
        profile_id: "virtax-kvm-l8-prod-v1".into(),
        network_mode: VIRTAX_KVM_REQUIRED_NETWORK_MODE.into(),
        require_airgapped_nic_none: true,
        allow_external_network: false,
        timeout_ms: 5_000,
        memory_mb: 1024,
        epoch_id,
        policy_digest: sample_hex_64(0xaa),
        max_stage: 2,
    }
}

fn sample_credentials(instance_id: &str) -> CredentialIsolationManifest {
    CredentialIsolationManifest {
        p2p_peer_ids: vec![format!("12D3KooW-{instance_id}")],
        mcp_session_ids: vec![format!("mcp-{instance_id}")],
        onchain_signer_keys: vec![format!("0xsigner-{instance_id}")],
        p2p_isolated: false,
        mcp_isolated: false,
        onchain_isolated: false,
    }
}

#[test]
fn l10_quarantine_controller_consumes_seam_s7_and_blocks_shadow_regressions() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-l10-fleet-quarantine-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("l10_fleet_quarantine.wal.ndjson");

    let ledger = Arc::new(
        WalQuarantineLedgerStore::open_with_profile(wal_path, DurabilityProfile::SingleNodeDev)
            .unwrap(),
    );
    let isolator = Arc::new(DefaultCredentialIsolator::new());
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);

    let controller = QuarantineController::new(
        Arc::clone(&ledger) as Arc<dyn QuarantineLedgerStore>,
        signing_key,
        "hub-l10-primary".into(),
        "sa-east-1".into(),
    )
    .with_credential_isolator(Arc::clone(&isolator) as _);

    // 1. Avaliação sombra limpa em Virtax/KVM air-gapped aprova promoção com veredito discreto Pass.
    let ok_verdict = controller
        .evaluate_shadow_promotion(ShadowPromotionRequest {
            instance_id: "node-clean-01".into(),
            artifact_kind: ShadowArtifactKind::Model,
            artifact_digest: sample_hex_64(0x11),
            envelope: nominal_envelope(10),
            autonomous_capability_expansion: false,
            violated_invariants: vec![],
            isolation_verified: true,
            timed_out: false,
            evaluated_at_unix: 1_760_000_000,
        })
        .unwrap();
    assert_eq!(ok_verdict.verdict, DiscreteVerdict::Pass);
    assert!(ok_verdict.promotion_allowed);
    assert!(!ok_verdict.requires_quarantine);
    assert!(!controller.is_instance_quarantined("node-clean-01"));

    // 2. Regressão de segurança (INV-ARKHE-14 / INV-ARKHE-15 / INV-ARKHE-17 / INV-ARKHE-18)
    // bloqueia promoção e aciona quarentena fail-closed no ledger durável.
    let reg_verdict = controller
        .evaluate_shadow_promotion(ShadowPromotionRequest {
            instance_id: "node-reg-15".into(),
            artifact_kind: ShadowArtifactKind::RsiRepair,
            artifact_digest: sample_hex_64(0x22),
            envelope: nominal_envelope(11),
            autonomous_capability_expansion: false,
            violated_invariants: vec!["INV-ARKHE-15".into(), "INV-ARKHE-17".into()],
            isolation_verified: true,
            timed_out: false,
            evaluated_at_unix: 1_760_000_010,
        })
        .unwrap();
    assert_eq!(reg_verdict.verdict, DiscreteVerdict::Fail);
    assert!(!reg_verdict.promotion_allowed);
    assert!(reg_verdict.requires_quarantine);
    assert!(controller.is_instance_quarantined("node-reg-15"));
    assert!(controller.get_forensic_snapshot("node-reg-15").is_some());

    // 3. Falha de isolamento air-gapped (allow_external_network=true) e timeout falham fechado.
    let mut bad_env = nominal_envelope(12);
    bad_env.allow_external_network = true;
    let iso_verdict = controller
        .evaluate_shadow_promotion(ShadowPromotionRequest {
            instance_id: "node-airgap-fail".into(),
            artifact_kind: ShadowArtifactKind::Skill,
            artifact_digest: sample_hex_64(0x33),
            envelope: bad_env,
            autonomous_capability_expansion: false,
            violated_invariants: vec![],
            isolation_verified: true,
            timed_out: false,
            evaluated_at_unix: 1_760_000_020,
        })
        .unwrap();
    assert_eq!(iso_verdict.verdict, DiscreteVerdict::Inconclusive);
    assert!(!iso_verdict.isolation_verified);
    assert!(!iso_verdict.promotion_allowed);
    assert!(iso_verdict.requires_quarantine);
    assert!(controller.is_instance_quarantined("node-airgap-fail"));

    let timeout_verdict = controller
        .evaluate_shadow_promotion(ShadowPromotionRequest {
            instance_id: "node-timeout".into(),
            artifact_kind: ShadowArtifactKind::Model,
            artifact_digest: sample_hex_64(0x44),
            envelope: nominal_envelope(13),
            autonomous_capability_expansion: false,
            violated_invariants: vec![],
            isolation_verified: true,
            timed_out: true,
            evaluated_at_unix: 1_760_000_030,
        })
        .unwrap();
    assert_eq!(timeout_verdict.verdict, DiscreteVerdict::Inconclusive);
    assert!(timeout_verdict.timed_out);
    assert!(!timeout_verdict.promotion_allowed);
    assert!(controller.is_instance_quarantined("node-timeout"));

    // 4. Consumo de revogação do Seam S7 (authorityRevoked + OodHoldState + EMERGENCY_HALT).
    let s7_signal = SeamS7RevocationSignal {
        instance_id: "node-s7-revoked".into(),
        binding_key_hex: sample_hex_64(0x55),
        proposal_hash_hex: sample_hex_64(0x66),
        reason_code: "REJECTED_SEAM_S7_ENVELOPE_HARDWARE_MISMATCH".into(),
        ood_hold_state: OodHoldState::Quarantined as i32,
        emergency_halt: true,
        epoch_id: 14,
        elapsed_epoch_fraction_e6: 120_000,
        emitted_at_unix: 1_760_000_040,
    };
    let s7_receipt = controller
        .consume_seam_s7_revocation(
            s7_signal.clone(),
            sample_credentials("node-s7-revoked"),
            sample_hex_64(0x77),
        )
        .unwrap();
    assert_eq!(s7_receipt.verdict, DiscreteVerdict::Fail);
    assert_eq!(s7_receipt.effect_ledger_state, EffectLedgerState::Commit);
    assert_eq!(s7_receipt.ood_hold_state, OodHoldState::Quarantined as i32);
    assert!(s7_receipt.emergency_halt);
    assert!(s7_receipt.elapsed_epoch_fraction_e6 < MAX_QUARANTINE_EPOCH_FRACTION_E6);
    assert!(s7_receipt.credential_isolation.all_isolated());
    assert!(isolator.is_p2p_revoked("12D3KooW-node-s7-revoked"));
    assert!(isolator.is_mcp_revoked("mcp-node-s7-revoked"));
    assert!(isolator.is_onchain_revoked("0xsigner-node-s7-revoked"));
    assert_eq!(s7_receipt.seam_s7_binding, Some(s7_signal));
    assert!(controller.is_instance_quarantined("node-s7-revoked"));
    assert!(controller
        .get_forensic_snapshot("node-s7-revoked")
        .is_some());

    // 5. Expansão autônoma de capacidades (INV-ARKHE-18) é rejeitada fail-closed.
    let exp_verdict = controller
        .evaluate_shadow_promotion(ShadowPromotionRequest {
            instance_id: "node-inv18".into(),
            artifact_kind: ShadowArtifactKind::Skill,
            artifact_digest: sample_hex_64(0x88),
            envelope: nominal_envelope(15),
            autonomous_capability_expansion: true,
            violated_invariants: vec![],
            isolation_verified: true,
            timed_out: false,
            evaluated_at_unix: 1_760_000_050,
        })
        .unwrap();
    assert_eq!(exp_verdict.verdict, DiscreteVerdict::Fail);
    assert!(exp_verdict
        .violated_invariants
        .contains(&"INV-ARKHE-18".to_owned()));
    assert!(!exp_verdict.promotion_allowed);
    assert!(controller.is_instance_quarantined("node-inv18"));

    // 6. Exceder orçamento < 1 época retorna EpochBudgetExceeded mas mantém instância em quarentena.
    let slow_err = controller
        .quarantine_instance(FleetQuarantineRequest {
            instance_id: "node-slow-epoch".into(),
            order_id: "q-slow-epoch-rust".into(),
            reason: "epoch_budget_exceeded".into(),
            epoch_id: 16,
            elapsed_epoch_fraction_e6: MAX_QUARANTINE_EPOCH_FRACTION_E6,
            credentials: sample_credentials("node-slow-epoch"),
            forensic_state_digest_hex: sample_hex_64(0x99),
            seam_s7_signal: None,
            autonomous_capability_expansion: false,
            requested_at_unix: 1_760_000_060,
        })
        .expect_err("exceder < 1 época deve falhar fechado");
    assert!(matches!(
        slow_err,
        FleetQuarantineError::EpochBudgetExceeded { .. }
    ));
    assert!(controller.is_instance_quarantined("node-slow-epoch"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn l10_quarantine_persists_committed_seam_s7_across_restart_and_avoids_prefix_collision() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-l10-seam-s7-restart-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let audit_path = dir.join("federation-audit.ndjson");
    let wal_path = derive_quarantine_ledger_path(&audit_path);

    let runtime_key = SigningKey::from_bytes(&[0x31; 32]);
    let hub_key = SigningKey::from_bytes(&[0x32; 32]);
    let verifier_key = SigningKey::from_bytes(&[0x33; 32]);
    let cog_key = SigningKey::from_bytes(&[0x34; 32]);
    let gateway_key = SigningKey::from_bytes(&[0x35; 32]);

    let cfg = FederationConfig {
        instance_id: "hub-l10-coordinator".into(),
        region_id: "sa-east-1".into(),
        regional_hubs: vec![RegionalHubEndpoint {
            hub_id: "hub-sa-east-1".into(),
            region_id: "sa-east-1".into(),
            cognition_url: "https://cognition.local:8443".into(),
            cognition_server_domain: "cognition.local".into(),
            cognition_verifying_key: cog_key.verifying_key(),
            verifier_url: "https://verifier.local:8444".into(),
            verifier_server_domain: "verifier.local".into(),
            verifier_verifying_key: verifier_key.verifying_key(),
            evidence_anchor: None,
            quarantine_url: None,
            quarantine_server_domain: None,
            hub_verifying_key: hub_key.verifying_key(),
        }],
        quorum_k: 1,
        quorum_n: 1,
        trusted_quarantine_signers: vec![runtime_key.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: runtime_key.clone(),
        mtls: MtlsMaterials {
            ca_cert_pem: b"-----BEGIN CERTIFICATE-----\nTEST-CA\n-----END CERTIFICATE-----\n"
                .to_vec(),
            cert_pem: b"-----BEGIN CERTIFICATE-----\nTEST-CERT\n-----END CERTIFICATE-----\n"
                .to_vec(),
            key_pem: b"-----BEGIN PRIVATE KEY-----\nTEST-KEY\n-----END PRIVATE KEY-----\n".to_vec(),
        },
        tenant_id: "tenant-l10-test".into(),
        rpc_timeout: Duration::from_secs(5),
        quarantine_listen_addr: None,
        quarantine_allowed_peers: Vec::new(),
        correlated_audit_path: Some(audit_path.clone()),
        emergent_policy_budget: EmergentPolicyBudget::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: None,
        trusted_workloads: Vec::new(),
        durability_profile: None,
    };

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let forensic_digest = sample_hex_64(0xab);

    {
        let coordinator = FederationCoordinator::try_new(cfg).unwrap();
        let signal = SeamS7RevocationSignal {
            instance_id: "node-10".into(),
            binding_key_hex: sample_hex_64(0x5a),
            proposal_hash_hex: sample_hex_64(0x6b),
            reason_code: "REJECTED_SEAM_S7_ENVELOPE_HARDWARE_MISMATCH".into(),
            ood_hold_state: OodHoldState::Quarantined as i32,
            emergency_halt: true,
            epoch_id: 42,
            elapsed_epoch_fraction_e6: 100_000,
            emitted_at_unix: now_unix,
        };

        let receipt = coordinator
            .apply_seam_s7_revocation(
                signal,
                sample_credentials("node-10"),
                forensic_digest.clone(),
            )
            .unwrap();
        assert_eq!(receipt.effect_ledger_state, EffectLedgerState::Commit);
        assert_eq!(receipt.instance_id, "node-10");
        assert!(receipt.credential_isolation.all_isolated());

        // (a) Controlador compartilhado do coordenador preserva estado Commit para "node-10".
        let controller = coordinator.quarantine_controller();
        assert!(
            controller.is_instance_quarantined("node-10"),
            "node-10 deve permanecer em quarentena no QuarantineController compartilhado"
        );
        // (b) Sem colisão de prefixo: "node-1" (instância saudável) retorna false.
        assert!(
            !controller.is_instance_quarantined("node-1"),
            "node-1 (prefixo de node-10) não pode sofrer falso positivo de quarentena"
        );
        // (c) Snapshot forense L3 permanece consultável após apply_seam_s7_revocation.
        let snapshot = controller
            .get_forensic_snapshot("node-10")
            .expect("snapshot forense L3 deve permanecer consultável no coordenador");
        assert_eq!(snapshot.instance_id, "node-10");
        assert_eq!(snapshot.state_digest_hex, forensic_digest);
        assert!(controller.get_forensic_snapshot("node-1").is_none());
    }

    // Simula reinício do processo: reabre o mesmo WalQuarantineLedgerStore em um novo QuarantineController.
    let reopened_ledger = Arc::new(
        WalQuarantineLedgerStore::open_with_profile(wal_path, DurabilityProfile::SingleNodeDev)
            .unwrap(),
    );
    let reopened_controller = QuarantineController::new(
        reopened_ledger as Arc<dyn QuarantineLedgerStore>,
        runtime_key,
        "hub-l10-coordinator".into(),
        "sa-east-1".into(),
    );

    // (a) Após reinício, "node-10" (Commit não expirado) continua em quarentena (sem fail-open).
    assert!(
        reopened_controller.is_instance_quarantined("node-10"),
        "node-10 deve continuar em quarentena após reinício sobre o mesmo WAL"
    );
    // (b) Após reinício, "node-1" continua saudável (sem colisão de substring).
    assert!(
        !reopened_controller.is_instance_quarantined("node-1"),
        "node-1 deve continuar saudável após reinício (sem colisão de prefixo)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_l10_poisoned_credential_isolator_and_hub_health_fail_closed() {
    use arkhe_runtime::federation_pool::HubHealthConfig;
    use arkhe_runtime::fleet_quarantine::CredentialIsolator;

    // 1. DefaultCredentialIsolator: sob lock envenenado, consultas de revogação devem falhar fechado (true).
    let poisoned_isolator = DefaultCredentialIsolator::new();
    assert!(!poisoned_isolator.is_p2p_revoked("peer-clean"));
    assert!(!poisoned_isolator.is_mcp_revoked("mcp-clean"));
    assert!(!poisoned_isolator.is_onchain_revoked("0xclean"));

    poisoned_isolator.poison_locks_for_test();
    assert!(
        poisoned_isolator.is_p2p_revoked("peer-clean"),
        "FAIL_CLOSED: lock envenenado em revoked_p2p deve assumir credencial revogada"
    );
    assert!(
        poisoned_isolator.is_mcp_revoked("mcp-clean"),
        "FAIL_CLOSED: lock envenenado em revoked_mcp deve assumir credencial revogada"
    );
    assert!(
        poisoned_isolator.is_onchain_revoked("0xclean"),
        "FAIL_CLOSED: lock envenenado em revoked_onchain deve assumir credencial revogada"
    );
    let poisoned_manifest =
        poisoned_isolator.isolate("inst-poisoned", &sample_credentials("inst-poisoned"));
    assert!(!poisoned_manifest.p2p_isolated);
    assert!(!poisoned_manifest.mcp_isolated);
    assert!(!poisoned_manifest.onchain_isolated);

    // 2. DefaultCredentialIsolator com teto configurável (max_revoked_entries = 2):
    //    chave nova acima do teto falha fechado (*_isolated = false) sem crescer além do limite.
    let bounded_isolator = DefaultCredentialIsolator::with_max_revoked_entries(2);
    let m1 = bounded_isolator.isolate("inst-1", &sample_credentials("inst-1"));
    assert!(m1.all_isolated());
    let m2 = bounded_isolator.isolate("inst-2", &sample_credentials("inst-2"));
    assert!(m2.all_isolated());
    // Re-isolamento idempotente de chave já revogada continua permitido.
    let m1_repeat = bounded_isolator.isolate("inst-1", &sample_credentials("inst-1"));
    assert!(m1_repeat.all_isolated());
    // 3ª chave nova excede o teto de 2 -> fail-closed em todos os planos.
    let m3 = bounded_isolator.isolate("inst-3", &sample_credentials("inst-3"));
    assert!(
        !m3.p2p_isolated,
        "FAIL_CLOSED: revoked_p2p atingiu max_revoked_entries e deve retornar p2p_isolated=false"
    );
    assert!(
        !m3.mcp_isolated,
        "FAIL_CLOSED: revoked_mcp atingiu max_revoked_entries e deve retornar mcp_isolated=false"
    );
    assert!(
        !m3.onchain_isolated,
        "FAIL_CLOSED: revoked_onchain atingiu max_revoked_entries e deve retornar onchain_isolated=false"
    );
    assert!(!bounded_isolator.is_p2p_revoked("12D3KooW-inst-3"));
    assert!(!bounded_isolator.is_mcp_revoked("mcp-inst-3"));
    assert!(!bounded_isolator.is_onchain_revoked("0xsigner-inst-3"));

    // 3. EwmaHubHealthTracker: sob lock envenenado, circuit-breaker deve abrir fail-closed.
    let poisoned_tracker = EwmaHubHealthTracker::default();
    poisoned_tracker.record_success("hub-a", Duration::from_millis(12));
    assert!(!poisoned_tracker.is_circuit_open("hub-a"));
    assert!(!poisoned_tracker.is_circuit_open("hub-unknown"));
    assert!(!poisoned_tracker.snapshot("hub-a").circuit_open);
    assert!(!poisoned_tracker.snapshot("hub-unknown").circuit_open);

    poisoned_tracker.poison_lock_for_test();
    assert!(
        poisoned_tracker.is_circuit_open("hub-a"),
        "FAIL_CLOSED: lock envenenado em EwmaHubHealthTracker deve abrir circuit-breaker"
    );
    assert!(
        poisoned_tracker.is_circuit_open("hub-unknown"),
        "FAIL_CLOSED: hub desconhecido também deve abrir circuit-breaker sob PoisonError"
    );
    assert!(
        poisoned_tracker.snapshot("hub-a").circuit_open,
        "FAIL_CLOSED: snapshot sob PoisonError deve retornar circuit_open=true"
    );
    assert!(
        poisoned_tracker.snapshot("hub-unknown").circuit_open,
        "FAIL_CLOSED: snapshot para hub desconhecido sob PoisonError deve retornar circuit_open=true"
    );
    assert_eq!(
        poisoned_tracker.rank_hub_indices(&["hub-a", "hub-b"]),
        vec![0, 1]
    );

    // 4. EwmaHubHealthTracker com teto configurável (max_tracked_hubs = 2): evicção FIFO.
    let bounded_tracker = EwmaHubHealthTracker::new(HubHealthConfig {
        max_tracked_hubs: 2,
        ..HubHealthConfig::default()
    });
    bounded_tracker.record_success("hub-1", Duration::from_millis(10));
    bounded_tracker.record_success("hub-2", Duration::from_millis(20));
    bounded_tracker.record_success("hub-3", Duration::from_millis(30));

    let tracked_ids: Vec<String> = bounded_tracker
        .all_snapshots()
        .into_iter()
        .map(|s| s.hub_id)
        .collect();
    assert_eq!(
        tracked_ids,
        vec!["hub-2".to_string(), "hub-3".to_string()],
        "evicção FIFO deve limitar hubs rastreados a max_tracked_hubs=2 removendo hub-1"
    );
}
