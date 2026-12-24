//! Testes de integração consumidor para finalidade fotônica e `arkhe.photonic.policy/1`.
//!
//! Cada teste negativo falha imediatamente caso o controle correspondente em
//! `PhotonicPolicyBundleView` ou `PhotonicFinalitySink` seja removido ou enfraquecido.

use arkhe_core::{
    photonic::{
        PhotonicExecutionReceipt, PhotonicIetfProfile, PhotonicPolicyRules,
        PhotonicRevocationState, PHOTONIC_POLICY_SCHEMA,
    },
    Digest32,
};
use arkhe_governance::policy_bundle::{
    sign_policy_bundle, PolicyPayload, SignedPolicyBundle, TrustStore,
};
use arkhe_kernel::photonic_policy::{
    sign_photonic_receipt, PhotonicFinalityError, PhotonicFinalitySink, PhotonicPolicyBundleView,
};
use ed25519_dalek::SigningKey;
use serde_json::json;

const NOW: i64 = 1_750_000_000;

fn policy_signer() -> SigningKey {
    SigningKey::from_bytes(&[0x11; 32])
}

fn receipt_signer() -> SigningKey {
    SigningKey::from_bytes(&[0x22; 32])
}

fn build_signed_photonic_bundle(
    signer: &SigningKey,
    rules: &PhotonicPolicyRules,
    version: u64,
    min_version: u64,
    issued_at: i64,
    expires_at: i64,
) -> SignedPolicyBundle {
    let payload = PolicyPayload {
        policy_id: "photonic-prod-policy".into(),
        statements: serde_json::to_value(rules).expect("serializar PhotonicPolicyRules"),
    };
    sign_policy_bundle(
        payload,
        version,
        min_version,
        "arkhe-governance-photonic",
        "photonic-policy-key-v1",
        issued_at,
        expires_at,
        signer,
    )
}

fn default_rules() -> PhotonicPolicyRules {
    PhotonicPolicyRules::from_value(json!({
        "schema": PHOTONIC_POLICY_SCHEMA,
        "policy_epoch": 7,
        "allowed_tenants": ["tenant-optical-a"],
        "allowed_data_classes": ["photonic-inference"],
        "power_bound_mw": 500,
        "thermal_bound_c": 70,
        "allowed_ietf_profiles": ["ietf-204", "optical-lane"],
        "max_freshness_secs": 60,
        "revoked_device_ids": ["photonic-dev-revoked"]
    }))
    .expect("regras padrão válidas")
}

fn build_signed_receipt(signer: &SigningKey) -> PhotonicExecutionReceipt {
    let mut receipt = PhotonicExecutionReceipt {
        receipt_id: "rcpt-photonic-001".into(),
        device_id: "photonic-dev-01".into(),
        key_id: "photonic-device-key-v1".into(),
        policy_epoch: 7,
        tenant: "tenant-optical-a".into(),
        data_class: "photonic-inference".into(),
        power_mw: 420,
        thermal_c: 58,
        ietf_profile: PhotonicIetfProfile::Ietf204,
        revocation_state: PhotonicRevocationState::Active,
        issued_at: NOW - 10,
        expires_at: NOW + 120,
        payload_digest: Digest32::blake3(b"PHOTONIC:TEST\0", b"frame-001"),
        signature: None,
    };
    sign_photonic_receipt(&mut receipt, signer);
    receipt
}

fn build_sink(rules: &PhotonicPolicyRules) -> PhotonicFinalitySink {
    let p_signer = policy_signer();
    let r_signer = receipt_signer();

    let mut policy_trust = TrustStore::new();
    policy_trust
        .insert_signing("photonic-policy-key-v1", &p_signer)
        .expect("inserir chave de política");

    let mut receipt_trust = TrustStore::new();
    receipt_trust
        .insert_signing("photonic-device-key-v1", &r_signer)
        .expect("inserir chave de recibo");

    let bundle = build_signed_photonic_bundle(&p_signer, rules, 2, 1, NOW - 60, NOW + 3600);
    let view = PhotonicPolicyBundleView::from_bundle(bundle, policy_trust, 1, NOW)
        .expect("bundle fotônico válido deve carregar");
    PhotonicFinalitySink::new(view, receipt_trust)
}

#[test]
fn test_invalid_receipt_signature_rejected() {
    let rules = default_rules();
    let mut sink = build_sink(&rules);
    let r_signer = receipt_signer();

    // Caso 1: assinatura corrompida (bit flip) deve ser rejeitada.
    let mut tampered = build_signed_receipt(&r_signer);
    tampered.signature.as_mut().expect("assinado")[0] ^= 0xff;
    let err = sink
        .admit(&tampered, NOW)
        .expect_err("assinatura corrompida deve ser rejeitada");
    assert_eq!(err, PhotonicFinalityError::InvalidReceiptSignature);

    // Caso 2: recibo assinado por chave não confiável (rogue signer) deve ser rejeitado.
    let rogue_signer = SigningKey::from_bytes(&[0x99; 32]);
    let rogue_receipt = build_signed_receipt(&rogue_signer);
    let err = sink
        .admit(&rogue_receipt, NOW)
        .expect_err("assinatura de chave não confiável deve ser rejeitada");
    assert_eq!(err, PhotonicFinalityError::InvalidReceiptSignature);

    // Caso 3: recibo sem assinatura deve ser rejeitado.
    let mut unsigned = build_signed_receipt(&r_signer);
    unsigned.signature = None;
    let err = sink
        .admit(&unsigned, NOW)
        .expect_err("recibo sem assinatura deve ser rejeitado");
    assert_eq!(err, PhotonicFinalityError::MissingReceiptSignature);

    assert!(
        sink.finalized_records().is_empty(),
        "nenhum recibo inválido pode ser admitido na finalidade"
    );
}

#[test]
fn test_expired_freshness_or_revoked_state_rejected() {
    let rules = default_rules();
    let mut sink = build_sink(&rules);
    let r_signer = receipt_signer();

    // Caso 1: recibo expirado (`now >= expires_at`).
    let mut expired = build_signed_receipt(&r_signer);
    expired.expires_at = NOW;
    sign_photonic_receipt(&mut expired, &r_signer);
    let err = sink
        .admit(&expired, NOW)
        .expect_err("recibo expirado deve ser rejeitado");
    assert!(
        matches!(err, PhotonicFinalityError::FreshnessRejected(_)),
        "esperado FreshnessRejected, obtido {err:?}"
    );

    // Caso 2: recibo fora da janela de frescor (`now - issued_at > max_freshness_secs`).
    let mut stale = build_signed_receipt(&r_signer);
    stale.issued_at = NOW - 61;
    stale.expires_at = NOW + 600;
    sign_photonic_receipt(&mut stale, &r_signer);
    let err = sink
        .admit(&stale, NOW)
        .expect_err("recibo obsoleto fora de max_freshness_secs deve ser rejeitado");
    assert!(
        matches!(err, PhotonicFinalityError::FreshnessRejected(_)),
        "esperado FreshnessRejected, obtido {err:?}"
    );

    // Caso 3: estado de revogação explícito `Revoked` ou `Unknown`.
    let mut revoked = build_signed_receipt(&r_signer);
    revoked.revocation_state = PhotonicRevocationState::Revoked;
    sign_photonic_receipt(&mut revoked, &r_signer);
    let err = sink
        .admit(&revoked, NOW)
        .expect_err("recibo em estado Revoked deve ser rejeitado");
    assert!(
        matches!(err, PhotonicFinalityError::RevocationRejected(_)),
        "esperado RevocationRejected, obtido {err:?}"
    );

    // Caso 4: dispositivo listado em `revoked_device_ids` do policy bundle.
    let mut revoked_dev = build_signed_receipt(&r_signer);
    revoked_dev.device_id = "photonic-dev-revoked".into();
    sign_photonic_receipt(&mut revoked_dev, &r_signer);
    let err = sink
        .admit(&revoked_dev, NOW)
        .expect_err("dispositivo revogado na política deve ser rejeitado");
    assert!(
        matches!(err, PhotonicFinalityError::RevocationRejected(_)),
        "esperado RevocationRejected, obtido {err:?}"
    );

    assert!(sink.finalized_records().is_empty());
}

#[test]
fn test_power_thermal_bound_and_ietf_profile_policy_bundle_enforced() {
    let rules = default_rules();
    let mut sink = build_sink(&rules);
    let r_signer = receipt_signer();

    // Caso 1: potência acima de `power_bound_mw` (500 mW).
    let mut high_power = build_signed_receipt(&r_signer);
    high_power.power_mw = 501;
    sign_photonic_receipt(&mut high_power, &r_signer);
    let err = sink
        .admit(&high_power, NOW)
        .expect_err("potência acima do limite deve ser rejeitada");
    assert_eq!(
        err,
        PhotonicFinalityError::PowerBoundExceeded {
            measured_mw: 501,
            bound_mw: 500
        }
    );

    // Caso 2: temperatura acima de `thermal_bound_c` (70 °C).
    let mut high_temp = build_signed_receipt(&r_signer);
    high_temp.thermal_c = 71;
    sign_photonic_receipt(&mut high_temp, &r_signer);
    let err = sink
        .admit(&high_temp, NOW)
        .expect_err("temperatura acima do limite deve ser rejeitada");
    assert_eq!(
        err,
        PhotonicFinalityError::ThermalBoundExceeded {
            measured_c: 71,
            bound_c: 70
        }
    );

    // Caso 3: perfil IETF 205 não permitido pela allowlist (`[ietf-204, optical-lane]`).
    let mut disallowed_profile = build_signed_receipt(&r_signer);
    disallowed_profile.ietf_profile = PhotonicIetfProfile::Ietf205;
    sign_photonic_receipt(&mut disallowed_profile, &r_signer);
    let err = sink
        .admit(&disallowed_profile, NOW)
        .expect_err("perfil IETF fora da allowlist deve ser rejeitado");
    assert_eq!(
        err,
        PhotonicFinalityError::IetfProfileNotAllowed(PhotonicIetfProfile::Ietf205)
    );

    // Caso 4: SignedPolicyBundle sem assinatura deve ser rejeitado em `from_bundle` (`SignaturePolicy::Required`).
    let mut unsigned_bundle =
        build_signed_photonic_bundle(&policy_signer(), &rules, 2, 1, NOW - 60, NOW + 3600);
    unsigned_bundle.signature = None;
    let mut policy_trust = TrustStore::new();
    policy_trust
        .insert_signing("photonic-policy-key-v1", &policy_signer())
        .expect("inserir chave de política");
    let err = PhotonicPolicyBundleView::from_bundle(unsigned_bundle, policy_trust, 1, NOW)
        .expect_err("bundle não assinado deve ser rejeitado com SignaturePolicy::Required");
    assert!(
        matches!(err, PhotonicFinalityError::PolicyBundleRejected(_)),
        "esperado PolicyBundleRejected, obtido {err:?}"
    );

    assert!(sink.finalized_records().is_empty());
}

#[test]
fn test_valid_photonic_receipt_admitted_and_replay_rejected() {
    let rules = default_rules();
    let mut sink = build_sink(&rules);
    let r_signer = receipt_signer();

    let receipt = build_signed_receipt(&r_signer);
    let record = sink
        .admit(&receipt, NOW)
        .expect("recibo fotônico válido deve passar nos 8/8 gates");
    assert_eq!(record.receipt_digest, receipt.digest());
    assert_eq!(record.policy_epoch, 7);
    assert_eq!(record.tenant, "tenant-optical-a");
    assert_eq!(record.data_class, "photonic-inference");
    assert_eq!(record.ietf_profile, PhotonicIetfProfile::Ietf204);
    assert_eq!(sink.finalized_records().len(), 1);

    // Replay do mesmo recibo deve ser rejeitado.
    let err = sink
        .admit(&receipt, NOW)
        .expect_err("replay de recibo já finalizado deve ser rejeitado");
    assert_eq!(
        err,
        PhotonicFinalityError::DuplicateReceipt(receipt.digest())
    );
}

#[test]
fn test_policy_bundle_rollback_expiry_epoch_tenant_and_data_class_rejected() {
    let rules = default_rules();
    let p_signer = policy_signer();
    let r_signer = receipt_signer();

    // Rollback: bundle com versão abaixo de min_version deve falhar em from_bundle.
    let mut policy_trust = TrustStore::new();
    policy_trust
        .insert_signing("photonic-policy-key-v1", &p_signer)
        .expect("inserir chave de política");
    let bundle_v2 = build_signed_photonic_bundle(&p_signer, &rules, 2, 1, NOW - 60, NOW + 3600);
    let err = PhotonicPolicyBundleView::from_bundle(bundle_v2, policy_trust, 3, NOW)
        .expect_err("rollback de versão do bundle deve ser rejeitado");
    assert!(
        matches!(err, PhotonicFinalityError::PolicyBundleRejected(_)),
        "esperado PolicyBundleRejected, obtido {err:?}"
    );

    let mut sink = build_sink(&rules);

    // Bundle expirado no momento da admissão (`verify_at` em `NOW + 4000`).
    let mut future_receipt = build_signed_receipt(&r_signer);
    future_receipt.issued_at = NOW + 3990;
    future_receipt.expires_at = NOW + 4100;
    sign_photonic_receipt(&mut future_receipt, &r_signer);
    let err = sink
        .admit(&future_receipt, NOW + 4000)
        .expect_err("bundle expirado no instante de admissão deve falhar fechado");
    assert!(matches!(
        err,
        PhotonicFinalityError::PolicyBundleRejected(_)
    ));

    // Divergência de policy_epoch.
    let mut wrong_epoch = build_signed_receipt(&r_signer);
    wrong_epoch.policy_epoch = 6;
    sign_photonic_receipt(&mut wrong_epoch, &r_signer);
    let err = sink
        .admit(&wrong_epoch, NOW)
        .expect_err("policy_epoch divergente deve ser rejeitado");
    assert_eq!(
        err,
        PhotonicFinalityError::PolicyEpochMismatch {
            expected: 7,
            actual: 6
        }
    );

    // Tenant fora da allowlist.
    let mut bad_tenant = build_signed_receipt(&r_signer);
    bad_tenant.tenant = "tenant-untrusted".into();
    sign_photonic_receipt(&mut bad_tenant, &r_signer);
    let err = sink
        .admit(&bad_tenant, NOW)
        .expect_err("tenant não autorizado deve ser rejeitado");
    assert_eq!(
        err,
        PhotonicFinalityError::TenantNotAllowed("tenant-untrusted".into())
    );

    // Data class fora da allowlist.
    let mut bad_data_class = build_signed_receipt(&r_signer);
    bad_data_class.data_class = "raw-secrets".into();
    sign_photonic_receipt(&mut bad_data_class, &r_signer);
    let err = sink
        .admit(&bad_data_class, NOW)
        .expect_err("data_class não autorizada deve ser rejeitada");
    assert_eq!(
        err,
        PhotonicFinalityError::DataClassNotAllowed("raw-secrets".into())
    );

    assert!(sink.finalized_records().is_empty());
}
