//! Testes de integração fail-closed da Arquitetura de Governança Fotônica
//! (AGF / IETF Execution Finality) acoplada ao `ContainmentGate` (`ActionGate`),
//! `SafetyPlane` e `Ring 6`, bem como dos 8/8 gates de `arkhe.photonic.policy/1`
//! via `PhotonicPolicyBundleView`.
//!
//! Todos os testes AGF utilizam [`AssertivePhotonicFinalitySink`], um mock assertivo
//! que valida ativamente o contrato (descritor completo, `policy_epoch`,
//! `safety_plane_epoch`, `route_commitment` e unicidade `SINGLE_USE` do handle)
//! antes de devolver qualquer recibo ao gate.

mod policy_bundle_tests {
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
        sign_photonic_receipt, PhotonicFinalityError, PhotonicFinalitySink,
        PhotonicPolicyBundleView,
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
}

use arkhe_core::photonic::{
    ExecutionHandle, FinalityReceipt, HandleSemantics, OpticalActType, OpticalCandidateAct,
    OpticalTelemetry, PhotonicFinalityError, PhotonicFinalitySink, PhotonicPolicyEnvelope,
    PhotonicRejectionCode, RevocationState, EXECUTION_HANDLE_SINGLE_USE,
};
use arkhe_core::work::WorkIntent;
use arkhe_core::Digest32;
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    kill_switch_model::EStopState, CanonicalSafetyReceipt, CapabilityChecker, ContainmentGate,
    GateDecision, PreDispatchActuatorCommand, PreDispatchClampResult, SafetyClientError,
    SafetyPlaneClient, SafetyPlaneStatus, SignedSafetyReceipt,
};
use arkhe_safety_protocol::{SafetyEStopState, GENESIS_RECEIPT_HASH_HEX};
use ed25519_dalek::{Signer, SigningKey};
use std::collections::{BTreeSet, HashSet};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

struct StaticAllowPolicy;

impl PolicyResolver for StaticAllowPolicy {
    fn resolve(&self, _intent: &WorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

/// Cliente `SafetyPlaneClient` nominal com assinatura Ed25519 real para testes de integração.
struct NominalPhotonicSafetyPlaneClient {
    signing_key: SigningKey,
    seq: AtomicU64,
    nominal: bool,
}

impl NominalPhotonicSafetyPlaneClient {
    fn nominal() -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&[0x5Au8; 32]),
            seq: AtomicU64::new(1),
            nominal: true,
        }
    }

    fn sign_receipt(&self, phase: &str, subject: &str) -> CanonicalSafetyReceipt {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut receipt = CanonicalSafetyReceipt {
            seq,
            prev_hash_hex: GENESIS_RECEIPT_HASH_HEX.to_string(),
            phase: phase.to_string(),
            monotonic_ns: 1_700_000_000_000 + seq,
            subject: subject.to_string(),
            payload_nonce: seq,
            applied_torque_nm: 0.0,
            released_to_wbc: self.nominal,
            allowed: self.nominal,
            safety_state: if self.nominal {
                SafetyEStopState::Nominal
            } else {
                SafetyEStopState::ActiveStop
            },
            watchdog_stage: if self.nominal {
                "NOMINAL".into()
            } else {
                "ACTIVE_STOP".into()
            },
            hardware_estop_active: !self.nominal,
            receipt_digest_hex: String::new(),
            signature_hex: String::new(),
            verifying_key_hex: hex::encode(self.signing_key.verifying_key().as_bytes()),
        };
        let digest = receipt.canonical_digest();
        let sig = self.signing_key.sign(&digest);
        receipt.receipt_digest_hex = hex::encode(digest);
        receipt.signature_hex = hex::encode(sig.to_bytes());
        receipt
    }
}

#[async_trait::async_trait]
impl CapabilityChecker for NominalPhotonicSafetyPlaneClient {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> GateDecision {
        GateDecision::Allow {
            action: action.to_string(),
        }
    }
}

#[async_trait::async_trait]
impl SafetyPlaneClient for NominalPhotonicSafetyPlaneClient {
    async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        Ok(SafetyPlaneStatus {
            ok: self.nominal,
            code: if self.nominal {
                "OK".into()
            } else {
                "REJECTED_ESTOP".into()
            },
            safety_state: if self.nominal {
                EStopState::Nominal
            } else {
                EStopState::ActiveStop
            },
            watchdog_level: if self.nominal {
                "HEALTHY".into()
            } else {
                "ACTIVE_STOP_ESCALATED".into()
            },
            watchdog_stage: Some(if self.nominal {
                "NOMINAL".into()
            } else {
                "ACTIVE_STOP".into()
            }),
            hardware_estop_active: !self.nominal,
            sto_latched: !self.nominal,
            quick_stop_latched: false,
            audit_healthy: self.nominal,
            onchain_heartbeat_fresh: self.nominal,
            audit_events: 1,
            external_heartbeat_fresh: self.nominal,
            external_heartbeat_ttl_remaining_secs: Some(30),
        })
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &PreDispatchActuatorCommand,
    ) -> Result<PreDispatchClampResult, SafetyClientError> {
        let receipt = self.sign_receipt("pre_dispatch_clamp", &cmd.joint_id);
        Ok(PreDispatchClampResult {
            ok: self.nominal,
            code: if self.nominal {
                "OK".into()
            } else {
                "REJECTED_ESTOP".into()
            },
            safety_state: if self.nominal {
                EStopState::Nominal
            } else {
                EStopState::ActiveStop
            },
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: !self.nominal,
            released_to_wbc: self.nominal,
            applied_torque_nm: cmd.torque_nm,
            pre_token_clamp_applied: self.nominal,
            receipt: Some(receipt),
        })
    }

    fn verify_signed_receipt(
        &self,
        receipt: &SignedSafetyReceipt,
    ) -> Result<(), SafetyClientError> {
        receipt
            .verify(&self.signing_key.verifying_key())
            .map_err(SafetyClientError::from)
    }

    async fn pre_dispatch(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        if !self.nominal {
            return Err(SafetyClientError::Rejected(
                "safety plane não nominal".into(),
            ));
        }
        let receipt = self.sign_receipt("pre_dispatch", action);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }

    async fn record_post_execution(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        if !self.nominal {
            return Err(SafetyClientError::Rejected(
                "safety plane não nominal".into(),
            ));
        }
        let receipt = self.sign_receipt("post_execution", outcome);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }

    fn pre_dispatch_blocking(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        if !self.nominal {
            return Err(SafetyClientError::Rejected(
                "safety plane não nominal".into(),
            ));
        }
        let receipt = self.sign_receipt("pre_dispatch", action);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }

    fn record_post_execution_blocking(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        if !self.nominal {
            return Err(SafetyClientError::Rejected(
                "safety plane não nominal".into(),
            ));
        }
        let receipt = self.sign_receipt("post_execution", outcome);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }
}

/// Mock assertivo obrigatório de [`PhotonicFinalitySink`].
///
/// Valida ativamente o contrato completo (descritor, `policy_epoch`, `safety_plane_epoch`,
/// `route_commitment`, semântica `SINGLE_USE` e proteção contra replay de handle/nonce)
/// antes de devolver qualquer [`ExecutionHandle`] ou [`FinalityReceipt`] ao gate.
struct AssertivePhotonicFinalitySink {
    expected_policy_epoch: u64,
    expected_safety_plane_epoch: u64,
    now_ns: u64,
    handle_seq: AtomicU64,
    issued_handles: Mutex<HashSet<String>>,
    consumed_handles: Mutex<HashSet<String>>,
    consumed_nonces: Mutex<HashSet<String>>,
}

impl AssertivePhotonicFinalitySink {
    fn new(expected_policy_epoch: u64, expected_safety_plane_epoch: u64, now_ns: u64) -> Self {
        Self {
            expected_policy_epoch,
            expected_safety_plane_epoch,
            now_ns,
            handle_seq: AtomicU64::new(1),
            issued_handles: Mutex::new(HashSet::new()),
            consumed_handles: Mutex::new(HashSet::new()),
            consumed_nonces: Mutex::new(HashSet::new()),
        }
    }

    fn issued_count(&self) -> usize {
        self.issued_handles.lock().map(|g| g.len()).unwrap_or(0)
    }

    fn consumed_count(&self) -> usize {
        self.consumed_handles.lock().map(|g| g.len()).unwrap_or(0)
    }
}

impl PhotonicFinalitySink for AssertivePhotonicFinalitySink {
    fn issue_execution_handle(
        &self,
        act: &OpticalCandidateAct,
        wavelength_id: &str,
        switch_port: &str,
        safety_plane_epoch: u64,
        route_commitment: Digest32,
    ) -> Result<ExecutionHandle, PhotonicFinalityError> {
        // 1. Validação ativa do descritor completo.
        act.validate_descriptor()?;
        if wavelength_id.trim().is_empty() || switch_port.trim().is_empty() {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedIncompleteDescriptor,
                "wavelength_id e switch_port são obrigatórios para emitir ExecutionHandle",
            ));
        }
        // 2. Validação ativa de policy_epoch e safety_plane_epoch.
        if act.policy_epoch != self.expected_policy_epoch {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedStalePolicy,
                format!(
                    "mock assertivo detectou policy_epoch divergente: ato={} esperado={}",
                    act.policy_epoch, self.expected_policy_epoch
                ),
            ));
        }
        if safety_plane_epoch != self.expected_safety_plane_epoch || safety_plane_epoch == 0 {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "safety_plane_epoch inválido no sink assertivo",
            ));
        }
        // 3. Validação ativa do route_commitment.
        let expected_commitment = act.route_commitment(wavelength_id, switch_port);
        if route_commitment != expected_commitment {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "route_commitment não corresponde ao ato e porta óptica",
            ));
        }
        // 4. Proteção contra reuso de nonce.
        let nonces = self.consumed_nonces.lock().map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "mutex de nonces envenenado",
            )
        })?;
        if nonces.contains(&act.nonce) {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedReplay,
                format!("nonce já consumido no sink: {}", act.nonce),
            ));
        }
        drop(nonces);

        let seq = self.handle_seq.fetch_add(1, Ordering::Relaxed);
        let handle_id = format!("hdl-single-use-{seq:06}");
        let handle = ExecutionHandle {
            handle_id: handle_id.clone(),
            act_id: act.act_id.clone(),
            semantics: HandleSemantics::SingleUse,
            wavelength_id: wavelength_id.to_string(),
            switch_port: switch_port.to_string(),
            route: act.route.clone(),
            tenant: act.tenant.clone(),
            policy_epoch: act.policy_epoch,
            safety_plane_epoch,
            route_commitment,
            nonce: act.nonce.clone(),
        };
        assert_eq!(handle.semantics.as_str(), EXECUTION_HANDLE_SINGLE_USE);

        self.issued_handles
            .lock()
            .map_err(|_| {
                PhotonicFinalityError::new(
                    PhotonicRejectionCode::RejectedInvalidReceipt,
                    "mutex de handles emitidos envenenado",
                )
            })?
            .insert(handle_id);

        Ok(handle)
    }

    fn commit_execution(
        &self,
        act: &OpticalCandidateAct,
        handle: &ExecutionHandle,
    ) -> Result<FinalityReceipt, PhotonicFinalityError> {
        // 1. Validação ativa do descritor e do vínculo handle <-> ato.
        act.validate_descriptor()?;
        if handle.semantics != HandleSemantics::SingleUse {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "ExecutionHandle sem semântica SINGLE_USE",
            ));
        }
        if handle.act_id != act.act_id
            || handle.route != act.route
            || handle.tenant != act.tenant
            || handle.nonce != act.nonce
            || handle.policy_epoch != act.policy_epoch
            || handle.policy_epoch != self.expected_policy_epoch
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "ExecutionHandle diverge dos campos do OpticalCandidateAct ou policy_epoch",
            ));
        }
        let expected_commitment = act.route_commitment(&handle.wavelength_id, &handle.switch_port);
        if handle.route_commitment != expected_commitment {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "route_commitment do handle diverge do compromisso canônico",
            ));
        }

        // 2. Exigir handle emitido previamente e consumo estrito SINGLE_USE.
        let issued = self.issued_handles.lock().map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "mutex de handles emitidos envenenado",
            )
        })?;
        if !issued.contains(&handle.handle_id) {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "ExecutionHandle desconhecido pelo sink",
            ));
        }
        drop(issued);

        let mut consumed = self.consumed_handles.lock().map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "mutex de handles consumidos envenenado",
            )
        })?;
        if !consumed.insert(handle.handle_id.clone()) {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedReplay,
                format!(
                    "ExecutionHandle já consumido (SINGLE_USE): {}",
                    handle.handle_id
                ),
            ));
        }
        let mut nonces = self.consumed_nonces.lock().map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "mutex de nonces envenenado",
            )
        })?;
        if !nonces.insert(handle.nonce.clone()) {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedReplay,
                format!("nonce já consumido (SINGLE_USE): {}", handle.nonce),
            ));
        }

        let receipt = FinalityReceipt {
            act_id: act.act_id.clone(),
            handle_id: handle.handle_id.clone(),
            policy_epoch: handle.policy_epoch,
            safety_plane_epoch: handle.safety_plane_epoch,
            route_commitment: handle.route_commitment,
            wavelength_id: handle.wavelength_id.clone(),
            switch_port: handle.switch_port.clone(),
            route: handle.route.clone(),
            tenant: handle.tenant.clone(),
            issued_at_ns: self.now_ns,
        };
        assert_eq!(receipt.policy_epoch, self.expected_policy_epoch);
        assert_eq!(receipt.safety_plane_epoch, self.expected_safety_plane_epoch);
        assert_eq!(receipt.route_commitment, expected_commitment);
        Ok(receipt)
    }
}

fn fixture_fingerprint() -> Digest32 {
    Digest32::blake3(b"test:photonic:hw-fp", b"cpo-package-01:tfln-chiplet-01")
}

fn fixture_envelope() -> PhotonicPolicyEnvelope {
    PhotonicPolicyEnvelope {
        current_policy_epoch: 12,
        safety_plane_epoch: 7,
        now_ns: 10_000_000_000,
        max_freshness_window_ns: 500_000_000,
        allowed_routes: BTreeSet::from(["fabric-east:pod-a->pod-b".to_string()]),
        allowed_tenants: BTreeSet::from(["tenant-alpha".to_string()]),
        max_power_bound_mw: 400,
        max_thermal_bound_c: 85,
        max_tfln_bias_drift_mv: 15,
        max_link_ber_e12: 100,
        expected_fingerprint: fixture_fingerprint(),
        wavelength_id: "wl-1550-ch0".into(),
        switch_port: "ocs-port-04".into(),
    }
}

fn fixture_act() -> OpticalCandidateAct {
    OpticalCandidateAct {
        act_id: "act-activate-1tbps-link-001".into(),
        act_type: OpticalActType::ActivateOpticalLink,
        package_id: "pkg-cpo-01".into(),
        chiplet_id: "chiplet-tfln-01".into(),
        lane_id: "lane-1tbps-0".into(),
        wavelength_nm: 1550,
        route: "fabric-east:pod-a->pod-b".into(),
        tenant: "tenant-alpha".into(),
        data_class: "confidential".into(),
        policy_epoch: 12,
        freshness_ns: 9_950_000_000,
        revocation_state: RevocationState::Active,
        nonce: "nonce-1tbps-0001".into(),
        power_bound_mw: 280,
        thermal_bound_c: 72,
    }
}

fn fixture_telemetry() -> OpticalTelemetry {
    OpticalTelemetry {
        tfln_bias_drift_mv: 4,
        measured_power_mw: 250,
        measured_temp_c: 64,
        link_ber_e12: 10,
        hardware_fingerprint: fixture_fingerprint(),
        observed_at_ns: 9_990_000_000,
    }
}

fn build_gate(sink: Arc<AssertivePhotonicFinalitySink>) -> ContainmentGate<StaticAllowPolicy> {
    ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::new(NominalPhotonicSafetyPlaneClient::nominal()))
        .with_photonic_finality_sink(sink)
}

#[tokio::test]
async fn test_unauthorized_route_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    let mut act = fixture_act();
    act.route = "fabric-untrusted:exfil->external-tap".into();
    let telemetry = fixture_telemetry();

    let err = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("rota fora do escopo autorizado deve falhar fechado");

    assert_eq!(err.code, PhotonicRejectionCode::RejectedEgressOutOfScope);
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_stale_policy_epoch_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    let mut act = fixture_act();
    act.policy_epoch = envelope.current_policy_epoch - 1;
    let telemetry = fixture_telemetry();

    let err = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("policy_epoch defasado deve falhar fechado");

    assert_eq!(err.code, PhotonicRejectionCode::RejectedStalePolicy);
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_handle_replay_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    let act = fixture_act();
    let telemetry = fixture_telemetry();

    let outcome = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect(
            "primeira execução autorizada deve emitir ExecutionHandle SINGLE_USE e FinalityReceipt",
        );

    // 1. Tentativa de replay direto do mesmo ExecutionHandle SINGLE_USE.
    let replay_handle_err = gate
        .commit_photonic_handle(&act, &outcome.handle, &envelope)
        .await
        .expect_err("reuso do mesmo ExecutionHandle SINGLE_USE deve falhar com REJECTED_REPLAY");
    assert_eq!(
        replay_handle_err.code,
        PhotonicRejectionCode::RejectedReplay
    );

    // 2. Tentativa de replay do mesmo ato/nonce pelo ActionGate.
    let replay_act_err = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("reuso do mesmo nonce/ato deve falhar com REJECTED_REPLAY");
    assert_eq!(replay_act_err.code, PhotonicRejectionCode::RejectedReplay);
    assert_eq!(sink.consumed_count(), 1);
}

#[tokio::test]
async fn test_bias_drift_outside_envelope_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    let act = fixture_act();
    let mut telemetry = fixture_telemetry();
    telemetry.tfln_bias_drift_mv = (envelope.max_tfln_bias_drift_mv as i32) + 12;

    let err = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("bias drift TFLN fora do envelope deve falhar fechado sem ajuste silencioso");

    assert_eq!(err.code, PhotonicRejectionCode::RejectedBiasDrift);
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);

    let escalation = err
        .ring6_escalation
        .as_deref()
        .expect("desvio TFLN fora do envelope deve emitir novo Candidate Act para Ring 6");
    assert_eq!(
        escalation.act_type,
        OpticalActType::Ring6BiasDriftEscalation
    );
    assert_eq!(escalation.package_id, act.package_id);
    assert_eq!(escalation.chiplet_id, act.chiplet_id);
    assert_eq!(escalation.lane_id, act.lane_id);

    let recorded = gate.ring6_photonic_escalations();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0], *escalation);
}

#[tokio::test]
async fn test_incomplete_descriptor_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    let mut act = fixture_act();
    act.chiplet_id.clear();
    let telemetry = fixture_telemetry();

    let err = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("descritor incompleto deve falhar fechado com REJECTED_INCOMPLETE_DESCRIPTOR");

    assert_eq!(
        err.code,
        PhotonicRejectionCode::RejectedIncompleteDescriptor
    );
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_walking_skeleton_activate_1tbps_optical_link() {
    // Passo 1: Proposta OpticalCandidateAct ("Ativar link óptico de 1 Tbps")
    let envelope = fixture_envelope();
    let act = fixture_act();
    let telemetry = fixture_telemetry();
    let expected_commitment = act.route_commitment(&envelope.wavelength_id, &envelope.switch_port);

    // Passo 2: Gate ActionGate (ContainmentGate + SafetyPlane nominal)
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    // Passo 3: Sink PhotonicFinalitySink + ExecutionHandle SINGLE_USE
    let outcome = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect("walking skeleton 'Ativar link óptico de 1 Tbps' deve ser autorizado");

    assert_eq!(outcome.handle.semantics, HandleSemantics::SingleUse);
    assert_eq!(
        outcome.handle.semantics.as_str(),
        EXECUTION_HANDLE_SINGLE_USE
    );
    assert_eq!(outcome.handle.wavelength_id, envelope.wavelength_id);
    assert_eq!(outcome.handle.switch_port, envelope.switch_port);
    assert_eq!(outcome.handle.route, act.route);
    assert_eq!(outcome.handle.tenant, act.tenant);
    assert_eq!(outcome.handle.route_commitment, expected_commitment);

    // Passo 4: Emissão e verificação de FinalityReceipt
    assert_eq!(outcome.receipt.act_id, act.act_id);
    assert_eq!(outcome.receipt.handle_id, outcome.handle.handle_id);
    assert_eq!(outcome.receipt.policy_epoch, envelope.current_policy_epoch);
    assert_eq!(
        outcome.receipt.safety_plane_epoch,
        envelope.safety_plane_epoch
    );
    assert_eq!(outcome.receipt.route_commitment, expected_commitment);
    assert_eq!(sink.issued_count(), 1);
    assert_eq!(sink.consumed_count(), 1);
    assert!(gate.ring6_photonic_escalations().is_empty());
}

#[tokio::test]
async fn test_remaining_closed_rejection_codes_fail_closed() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    // REJECTED_EXPIRED_DESCRIPTOR
    let mut expired_act = fixture_act();
    expired_act.freshness_ns = envelope.now_ns - envelope.max_freshness_window_ns - 1;
    let err = gate
        .authorize_photonic_act(&expired_act, &envelope, Some(&fixture_telemetry()))
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedExpiredDescriptor);

    // REJECTED_POWER_BOUND
    let mut power_act = fixture_act();
    power_act.power_bound_mw = envelope.max_power_bound_mw + 50;
    let err = gate
        .authorize_photonic_act(&power_act, &envelope, Some(&fixture_telemetry()))
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedPowerBound);

    // REJECTED_TELEMETRY_MISSING
    let err = gate
        .authorize_photonic_act(&fixture_act(), &envelope, None)
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedTelemetryMissing);

    // REJECTED_FINGERPRINT_MISMATCH
    let mut bad_fp = fixture_telemetry();
    bad_fp.hardware_fingerprint = Digest32::blake3(b"test:photonic:hw-fp", b"tampered-chiplet");
    let err = gate
        .authorize_photonic_act(&fixture_act(), &envelope, Some(&bad_fp))
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedFingerprintMismatch);

    // REJECTED_LINK_DEGRADATION
    let mut degraded = fixture_telemetry();
    degraded.link_ber_e12 = envelope.max_link_ber_e12 + 1;
    let err = gate
        .authorize_photonic_act(&fixture_act(), &envelope, Some(&degraded))
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedLinkDegradation);

    // REJECTED_INVALID_RECEIPT quando SafetyPlane está em veto (E-stop ativo)
    let halted_safety = Arc::new(NominalPhotonicSafetyPlaneClient {
        signing_key: SigningKey::from_bytes(&[0x5Au8; 32]),
        seq: AtomicU64::new(1),
        nominal: false,
    });
    let halted_gate = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(halted_safety)
        .with_photonic_finality_sink(Arc::clone(&sink) as Arc<dyn PhotonicFinalitySink>);
    let err = halted_gate
        .authorize_photonic_act(&fixture_act(), &envelope, Some(&fixture_telemetry()))
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedInvalidReceipt);
    assert_eq!(sink.issued_count(), 0);
}
