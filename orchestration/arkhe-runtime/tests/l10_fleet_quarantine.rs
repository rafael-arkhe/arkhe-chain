//! Teste de integração consumidor em Rust para `QuarantineController` L10 (`IFleetQuarantine`),
//! `ShadowEvalVerdict` (Virtax/KVM air-gapped L8), gancho de revogação Seam S7 e
//! `EffectLedgerState` durável (`WalQuarantineLedgerStore`).

use arkhe_federation_proto::OodHoldState;
use arkhe_runtime::{
    effect_ledger::{EffectLedgerState, QuarantineLedgerStore},
    federation::WalQuarantineLedgerStore,
    fleet_quarantine::{
        CredentialIsolationManifest, DefaultCredentialIsolator, DiscreteVerdict,
        FleetQuarantineError, FleetQuarantineRequest, IFleetQuarantine, QuarantineController,
        SeamS7RevocationSignal, ShadowArtifactKind, ShadowPromotionRequest, VirtaxKvmEnvelope,
        MAX_QUARANTINE_EPOCH_FRACTION_E6, VIRTAX_KVM_REQUIRED_NETWORK_MODE,
    },
};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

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

    let ledger = Arc::new(WalQuarantineLedgerStore::open(wal_path).unwrap());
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
