//! Testes de integração fail-closed da Arquitetura de Governança Fotônica
//! (AGF / IETF Execution Finality) acoplada ao `ContainmentGate` (`ActionGate`),
//! `SafetyPlane` e `Ring 6`, dos 8/8 gates de `arkhe.photonic.policy/1` via
//! `PhotonicPolicyBundleView`, da camada assíncrona de evidência fotônica fail-closed
//! (telemetria gNMI 100 ms, reconciliação de fingerprint óptico V1/H5 e tripwire
//! `pre-FEC BER` com escalonamento `L2`/`L3` em Ring 6) e dos testes consumidores ponta
//! a ponta do verificador externo independente `verification/crates/photonic-h5-verifier`.
//!
//! Todos os testes AGF utilizam [`AssertivePhotonicFinalitySink`], um mock assertivo
//! que valida ativamente o contrato (descritor completo, `policy_epoch`,
//! `safety_plane_epoch`, `route_commitment` e unicidade `SINGLE_USE` do handle)
//! antes de devolver qualquer recibo ao gate.

use arkhe_core::photonic::{
    ExecutionHandle, FinalityReceipt, GnmiTelemetrySample, HandleSemantics, OpticalActType,
    OpticalCandidateAct, OpticalIoFingerprint, PhotonicDegradationTier, PhotonicEvidenceProvider,
    PhotonicFinalityError, PhotonicFinalitySink, PhotonicIetfProfile, PhotonicPolicyEnvelope,
    PhotonicPolicyRules, PhotonicRejectionCode, RevocationState, EXECUTION_HANDLE_SINGLE_USE,
    GNMI_MAX_AGE_NS, GNMI_TELEMETRY_CADENCE_MS, MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS,
    PHOTONIC_H5_VERDICT_SCHEMA, PHOTONIC_POLICY_SCHEMA,
};
use arkhe_core::work::WorkIntent;
use arkhe_core::Digest32;
use arkhe_governance::policy_bundle::{
    sign_policy_bundle, PolicyPayload, SignedPolicyBundle, TrustStore,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    kill_switch_model::EStopState, CanonicalSafetyReceipt, CapabilityChecker, ContainmentGate,
    GateDecision, PreDispatchActuatorCommand, PreDispatchClampResult, SafetyClientError,
    SafetyPlaneClient, SafetyPlaneStatus, SignedSafetyReceipt, PHOTONIC_RING6_BIAS_DRIFT_EVENT,
};
use arkhe_safety_protocol::{SafetyEStopState, GENESIS_RECEIPT_HASH_HEX};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex, OnceLock,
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

#[async_trait]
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

#[async_trait]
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
            allowed: self.nominal,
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
    commit_calls: AtomicU64,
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
            commit_calls: AtomicU64::new(0),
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

    fn commit_count(&self) -> usize {
        self.commit_calls.load(Ordering::SeqCst) as usize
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
        self.commit_calls.fetch_add(1, Ordering::SeqCst);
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
        allowed_data_classes: BTreeSet::from([
            "confidential".to_string(),
            "tensor-egress".to_string(),
        ]),
        allowed_ietf_profiles: vec![
            PhotonicIetfProfile::Ietf204WavelengthRetune,
            PhotonicIetfProfile::Ietf205OpticalTensorEgress,
            PhotonicIetfProfile::OpticalLaneActivation,
        ],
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
        ietf_profile: PhotonicIetfProfile::OpticalLaneActivation,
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

const FIXTURE_NOW_SECS: i64 = 10;

fn fixture_policy_signer() -> SigningKey {
    SigningKey::from_bytes(&[0x11u8; 32])
}

fn fixture_policy_trust_store(signer: &SigningKey) -> TrustStore {
    let mut store = TrustStore::new();
    store
        .insert_signing("photonic-policy-key-v1", signer)
        .expect("inserir chave de política fotônica");
    store
}

fn fixture_policy_rules() -> PhotonicPolicyRules {
    PhotonicPolicyRules::from_value(serde_json::json!({
        "schema": PHOTONIC_POLICY_SCHEMA,
        "policy_epoch": 12,
        "allowed_tenants": ["tenant-alpha"],
        "allowed_data_classes": ["confidential", "tensor-egress"],
        "power_bound_mw": 400,
        "thermal_bound_c": 85,
        "allowed_ietf_profiles": ["IETF-204", "IETF-205", "Optical-Lane-Activation"],
        "max_freshness_secs": 1,
        "revoked_device_ids": ["pkg-revoked-01"]
    }))
    .expect("regras padrão de política fotônica válidas")
}

fn build_signed_photonic_policy_bundle(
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

fn build_gate_with_policy_rules(
    sink: Arc<AssertivePhotonicFinalitySink>,
    rules: &PhotonicPolicyRules,
) -> ContainmentGate<StaticAllowPolicy> {
    let signer = fixture_policy_signer();
    let trust = fixture_policy_trust_store(&signer);
    let bundle = build_signed_photonic_policy_bundle(
        &signer,
        rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    let mut gate = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::new(NominalPhotonicSafetyPlaneClient::nominal()))
        .with_photonic_finality_sink(sink);
    gate.with_photonic_policy_bundle(&bundle, trust, 1, FIXTURE_NOW_SECS)
        .expect("bundle de política fotônica válido deve ser acoplado ao ContainmentGate");
    gate
}

fn build_gate(sink: Arc<AssertivePhotonicFinalitySink>) -> ContainmentGate<StaticAllowPolicy> {
    build_gate_with_policy_rules(sink, &fixture_policy_rules())
}

fn build_governed_gate(
    sink: Arc<AssertivePhotonicFinalitySink>,
    envelope: &PhotonicPolicyEnvelope,
) -> (
    ContainmentGate<StaticAllowPolicy>,
    Arc<MockPhotonicEvidenceProvider>,
) {
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(envelope));
    let gate = build_gate(sink)
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));
    (gate, provider)
}

#[tokio::test]
async fn test_unauthorized_route_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (gate, _provider) = build_governed_gate(Arc::clone(&sink), &envelope);

    let mut act = fixture_act();
    act.route = "fabric-untrusted:exfil->external-tap".into();

    let err = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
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
    let (gate, _provider) = build_governed_gate(Arc::clone(&sink), &envelope);

    let mut act = fixture_act();
    act.policy_epoch = envelope.current_policy_epoch - 1;

    let err = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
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
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));

    let act = fixture_act();

    let outcome = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect(
            "primeira execução autorizada via authorize_photonic_act_with_evidence deve emitir ExecutionHandle SINGLE_USE e FinalityReceipt",
        );
    assert_eq!(outcome.handle.semantics, HandleSemantics::SingleUse);
    assert_eq!(sink.issued_count(), 1);
    assert_eq!(sink.consumed_count(), 1);

    // 1. Tentativa de replay do mesmo ato/nonce pelo único ponto de efetivação com evidência.
    let replay_act_err = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("reuso do mesmo nonce/ato deve falhar com REJECTED_REPLAY");
    assert_eq!(replay_act_err.code, PhotonicRejectionCode::RejectedReplay);
    assert_eq!(sink.issued_count(), 1);
    assert_eq!(sink.consumed_count(), 1);

    // 2. Tentativa de replay de ExecutionHandle SINGLE_USE mesmo com nonce distinto
    //    (sink reemitindo handle_id já consumido) deve ser bloqueada antes de commit_execution.
    struct FixedHandleReplaySink {
        fixed_handle_id: String,
        now_ns: u64,
        commit_attempts: AtomicU64,
    }

    impl PhotonicFinalitySink for FixedHandleReplaySink {
        fn issue_execution_handle(
            &self,
            act: &OpticalCandidateAct,
            wavelength_id: &str,
            switch_port: &str,
            safety_plane_epoch: u64,
            route_commitment: Digest32,
        ) -> Result<ExecutionHandle, PhotonicFinalityError> {
            Ok(ExecutionHandle {
                handle_id: self.fixed_handle_id.clone(),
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
            })
        }

        fn commit_execution(
            &self,
            act: &OpticalCandidateAct,
            handle: &ExecutionHandle,
        ) -> Result<FinalityReceipt, PhotonicFinalityError> {
            self.commit_attempts.fetch_add(1, Ordering::SeqCst);
            Ok(FinalityReceipt {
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
            })
        }
    }

    let colliding_sink = Arc::new(FixedHandleReplaySink {
        fixed_handle_id: "hdl-single-use-fixed-000001".into(),
        now_ns: envelope.now_ns,
        commit_attempts: AtomicU64::new(0),
    });
    let signer = fixture_policy_signer();
    let trust = fixture_policy_trust_store(&signer);
    let bundle = build_signed_photonic_policy_bundle(
        &signer,
        &fixture_policy_rules(),
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    let mut colliding_gate = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::new(NominalPhotonicSafetyPlaneClient::nominal()))
        .with_photonic_finality_sink(Arc::clone(&colliding_sink) as Arc<dyn PhotonicFinalitySink>)
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));
    colliding_gate
        .with_photonic_policy_bundle(&bundle, trust, 1, FIXTURE_NOW_SECS)
        .expect("bundle de política fotônica válido deve ser acoplado");

    let mut first_act = fixture_act();
    first_act.nonce = "nonce-handle-replay-1".into();
    colliding_gate
        .authorize_photonic_act_with_evidence(&first_act, &envelope)
        .await
        .expect("primeira efetivação do handle SINGLE_USE deve suceder");
    assert_eq!(colliding_sink.commit_attempts.load(Ordering::SeqCst), 1);

    let mut second_act = fixture_act();
    second_act.nonce = "nonce-handle-replay-2".into();
    let replay_handle_err = colliding_gate
        .authorize_photonic_act_with_evidence(&second_act, &envelope)
        .await
        .expect_err("reuso de ExecutionHandle SINGLE_USE deve falhar com REJECTED_REPLAY");
    assert_eq!(
        replay_handle_err.code,
        PhotonicRejectionCode::RejectedReplay
    );
    assert_eq!(
        colliding_sink.commit_attempts.load(Ordering::SeqCst),
        1,
        "handle repetido deve ser rejeitado antes de sink.commit_execution"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_concurrent_single_use_handle_and_nonce_allow_exactly_one_commit() {
    use tokio::sync::Barrier;

    struct YieldingSafetyPlaneClient {
        inner: NominalPhotonicSafetyPlaneClient,
        pre_dispatch_calls: AtomicU64,
    }

    impl YieldingSafetyPlaneClient {
        fn new() -> Self {
            Self {
                inner: NominalPhotonicSafetyPlaneClient::nominal(),
                pre_dispatch_calls: AtomicU64::new(0),
            }
        }
    }

    #[async_trait]
    impl CapabilityChecker for YieldingSafetyPlaneClient {
        async fn check_capability(
            &self,
            principal: &str,
            action: &str,
            scope: &str,
            now: u64,
        ) -> GateDecision {
            self.inner
                .check_capability(principal, action, scope, now)
                .await
        }
    }

    #[async_trait]
    impl SafetyPlaneClient for YieldingSafetyPlaneClient {
        async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
            tokio::task::yield_now().await;
            self.inner.fetch_status().await
        }

        async fn check_pre_dispatch_clamp(
            &self,
            cmd: &PreDispatchActuatorCommand,
        ) -> Result<PreDispatchClampResult, SafetyClientError> {
            self.inner.check_pre_dispatch_clamp(cmd).await
        }

        fn verify_signed_receipt(
            &self,
            receipt: &SignedSafetyReceipt,
        ) -> Result<(), SafetyClientError> {
            self.inner.verify_signed_receipt(receipt)
        }

        async fn pre_dispatch(
            &self,
            intent_digest: &str,
            action: &str,
            principal: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            self.pre_dispatch_calls.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            self.inner
                .pre_dispatch(intent_digest, action, principal)
                .await
        }

        async fn record_post_execution(
            &self,
            intent_digest: &str,
            authorization_ref: &str,
            outcome: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            tokio::task::yield_now().await;
            self.inner
                .record_post_execution(intent_digest, authorization_ref, outcome)
                .await
        }

        fn pre_dispatch_blocking(
            &self,
            intent_digest: &str,
            action: &str,
            principal: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            self.inner
                .pre_dispatch_blocking(intent_digest, action, principal)
        }

        fn record_post_execution_blocking(
            &self,
            intent_digest: &str,
            authorization_ref: &str,
            outcome: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            self.inner
                .record_post_execution_blocking(intent_digest, authorization_ref, outcome)
        }
    }

    struct CollidingHandleSink {
        fixed_handle_id: String,
        now_ns: u64,
        commit_attempts: AtomicU64,
    }

    impl PhotonicFinalitySink for CollidingHandleSink {
        fn issue_execution_handle(
            &self,
            act: &OpticalCandidateAct,
            wavelength_id: &str,
            switch_port: &str,
            safety_plane_epoch: u64,
            route_commitment: Digest32,
        ) -> Result<ExecutionHandle, PhotonicFinalityError> {
            Ok(ExecutionHandle {
                handle_id: self.fixed_handle_id.clone(),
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
            })
        }

        fn commit_execution(
            &self,
            act: &OpticalCandidateAct,
            handle: &ExecutionHandle,
        ) -> Result<FinalityReceipt, PhotonicFinalityError> {
            self.commit_attempts.fetch_add(1, Ordering::SeqCst);
            Ok(FinalityReceipt {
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
            })
        }
    }

    const CONCURRENCY: usize = 8;
    let envelope = fixture_envelope();
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let signer = fixture_policy_signer();
    let trust = fixture_policy_trust_store(&signer);
    let bundle = build_signed_photonic_policy_bundle(
        &signer,
        &fixture_policy_rules(),
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );

    // Cenário A: N chamadas concorrentes com o mesmo nonce em authorize_photonic_act_with_evidence
    // devem permitir exatamente 1 efetivação e 1 pre_dispatch (sem TOCTOU antes de .await).
    let safety_a = Arc::new(YieldingSafetyPlaneClient::new());
    let sink_a = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let mut gate_a = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::clone(&safety_a) as Arc<dyn SafetyPlaneClient>)
        .with_photonic_finality_sink(Arc::clone(&sink_a) as Arc<dyn PhotonicFinalitySink>)
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));
    gate_a
        .with_photonic_policy_bundle(&bundle, trust.clone(), 1, FIXTURE_NOW_SECS)
        .expect("bundle válido deve acoplar em gate_a");
    let gate_a = Arc::new(gate_a);

    let act_a = fixture_act();
    let barrier_a = Arc::new(Barrier::new(CONCURRENCY));
    let mut handles_a = Vec::with_capacity(CONCURRENCY);
    for _ in 0..CONCURRENCY {
        let g = Arc::clone(&gate_a);
        let a = act_a.clone();
        let e = envelope.clone();
        let b = Arc::clone(&barrier_a);
        handles_a.push(tokio::spawn(async move {
            b.wait().await;
            g.authorize_photonic_act_with_evidence(&a, &e).await
        }));
    }
    let mut results_a = Vec::with_capacity(CONCURRENCY);
    for h in handles_a {
        results_a.push(
            h.await
                .expect("task concorrente A não deve entrar em pânico"),
        );
    }

    let ok_a = results_a.iter().filter(|r| r.is_ok()).count();
    let replay_a = results_a
        .iter()
        .filter(|r| {
            matches!(
                r,
                Err(err) if err.code == PhotonicRejectionCode::RejectedReplay
            )
        })
        .count();
    assert_eq!(
        ok_a, 1,
        "exatamente 1 chamada concorrente com mesmo nonce deve suceder"
    );
    assert_eq!(
        replay_a,
        CONCURRENCY - 1,
        "todas as demais chamadas concorrentes devem falhar com REJECTED_REPLAY"
    );
    assert_eq!(
        safety_a.pre_dispatch_calls.load(Ordering::SeqCst),
        1,
        "reserva atômica pré-commit deve impedir múltiplas chamadas concorrentes a SafetyPlane::pre_dispatch"
    );
    assert_eq!(sink_a.issued_count(), 1);
    assert_eq!(sink_a.consumed_count(), 1);

    // Cenário B: N chamadas concorrentes com nonces distintos, porém sink retornando o mesmo
    // handle_id SINGLE_USE, devem permitir exatamente 1 commit_execution.
    let safety_b = Arc::new(YieldingSafetyPlaneClient::new());
    let sink_b = Arc::new(CollidingHandleSink {
        fixed_handle_id: "hdl-single-use-concurrent-0001".into(),
        now_ns: envelope.now_ns,
        commit_attempts: AtomicU64::new(0),
    });
    let mut gate_b = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::clone(&safety_b) as Arc<dyn SafetyPlaneClient>)
        .with_photonic_finality_sink(Arc::clone(&sink_b) as Arc<dyn PhotonicFinalitySink>)
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));
    gate_b
        .with_photonic_policy_bundle(&bundle, trust, 1, FIXTURE_NOW_SECS)
        .expect("bundle válido deve acoplar em gate_b");
    let gate_b = Arc::new(gate_b);

    let barrier_b = Arc::new(Barrier::new(CONCURRENCY));
    let mut handles_b = Vec::with_capacity(CONCURRENCY);
    for idx in 0..CONCURRENCY {
        let g = Arc::clone(&gate_b);
        let mut a = fixture_act();
        a.nonce = format!("nonce-concurrent-handle-{idx:02}");
        let e = envelope.clone();
        let b = Arc::clone(&barrier_b);
        handles_b.push(tokio::spawn(async move {
            b.wait().await;
            g.authorize_photonic_act_with_evidence(&a, &e).await
        }));
    }
    let mut results_b = Vec::with_capacity(CONCURRENCY);
    for h in handles_b {
        results_b.push(
            h.await
                .expect("task concorrente B não deve entrar em pânico"),
        );
    }

    let ok_b = results_b.iter().filter(|r| r.is_ok()).count();
    let replay_b = results_b
        .iter()
        .filter(|r| {
            matches!(
                r,
                Err(err) if err.code == PhotonicRejectionCode::RejectedReplay
            )
        })
        .count();
    assert_eq!(
        ok_b, 1,
        "exatamente 1 chamada concorrente com mesmo handle_id SINGLE_USE deve suceder"
    );
    assert_eq!(
        replay_b,
        CONCURRENCY - 1,
        "todas as demais chamadas concorrentes com handle_id repetido devem falhar com REJECTED_REPLAY"
    );
    assert_eq!(
        sink_b.commit_attempts.load(Ordering::SeqCst),
        1,
        "reserva atômica pré-commit deve impedir múltiplas invocações a sink.commit_execution"
    );
}

#[tokio::test]
async fn test_bias_drift_outside_envelope_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (gate, provider) = build_governed_gate(Arc::clone(&sink), &envelope);

    let act = fixture_act();
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-bias-drift-direct".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - 10_000_000,
        pre_fec_ber_e12: 10,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: (envelope.max_tfln_bias_drift_mv as i32) + 12,
        measured_power_mw: 250,
        measured_temp_c: 64,
        hardware_fingerprint: envelope.expected_fingerprint,
    });

    let root_before = gate.photonic_mmr_root();
    assert!(
        root_before.is_none(),
        "raiz MMR V1/H5 deve iniciar vazia antes do escalonamento"
    );

    let err = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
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

    let records = gate.photonic_evidence_records();
    assert_eq!(
        records.len(),
        1,
        "escalonamento de bias drift em Ring 6 deve ancorar 1 registro no log V1/H5 MMR"
    );
    assert_eq!(records[0].envelope.kind, PHOTONIC_RING6_BIAS_DRIFT_EVENT);

    let root_after = gate.photonic_mmr_root();
    assert_ne!(
        root_after, root_before,
        "raiz do MMR V1/H5 deve mudar após escalonamento de bias drift em Ring 6"
    );
    assert_eq!(root_after, Some(records[0].mmr_root));

    let recorded = gate.ring6_photonic_escalations();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].act, *escalation);
    assert_eq!(
        recorded[0].evidence_hash,
        *records[0].envelope.record_hash.as_bytes()
    );
    assert_eq!(recorded[0].mmr_leaf_index, records[0].mmr_leaf_index);
}

#[tokio::test]
async fn test_bias_drift_outside_envelope_anchored_in_v1_h5_mmr() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let drifted_mv = (envelope.max_tfln_bias_drift_mv as i32) + 18;
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-bias-drift".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - 15_000_000,
        pre_fec_ber_e12: 12,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: drifted_mv,
        measured_power_mw: 245,
        measured_temp_c: 64,
        hardware_fingerprint: envelope.expected_fingerprint,
    });
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));

    let root_before = gate.photonic_mmr_root();
    assert!(root_before.is_none());

    let act = fixture_act();
    let err = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("bias drift TFLN fora do envelope via gNMI deve falhar fechado em Ring 6");

    assert_eq!(err.code, PhotonicRejectionCode::RejectedBiasDrift);
    assert_eq!(
        sink.issued_count(),
        0,
        "nenhum ExecutionHandle pode ser emitido sob bias drift fora do envelope"
    );
    assert_eq!(
        sink.consumed_count(),
        0,
        "atuador óptico não pode ser invocado sob bias drift fora do envelope"
    );

    let escalation = err
        .ring6_escalation
        .as_deref()
        .expect("bias drift TFLN fora do envelope deve emitir Candidate Act para Ring 6");
    assert_eq!(
        escalation.act_type,
        OpticalActType::Ring6BiasDriftEscalation
    );

    // (1) photonic_evidence_records() contém "photonic.ring6.bias_drift_escalation"
    let records = gate.photonic_evidence_records();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].envelope.kind,
        "photonic.ring6.bias_drift_escalation"
    );
    assert_eq!(records[0].gnmi_sample.tfln_bias_drift_mv, drifted_mv);
    assert_eq!(
        records[0].gnmi_sample.stream_id,
        "gnmi-stream-cpo-bias-drift"
    );
    assert_eq!(
        Some(records[0].public_key_hex.as_str()),
        gate.photonic_verifying_key_hex().as_deref()
    );
    assert!(!records[0].signature_hex.is_empty());

    // (2) photonic_mmr_root() muda após o escalonamento
    let root_after_first = gate.photonic_mmr_root();
    assert_ne!(root_after_first, root_before);
    assert_eq!(root_after_first, Some(records[0].mmr_root));

    // (3) ring6_photonic_escalations()[0].evidence_hash coincide com o hash do registro V1/H5
    let escalations = gate.ring6_photonic_escalations();
    assert_eq!(escalations.len(), 1);
    assert_eq!(escalations[0].act, *escalation);
    assert_eq!(
        escalations[0].evidence_hash,
        *records[0].envelope.record_hash.as_bytes()
    );
    assert_eq!(escalations[0].mmr_leaf_index, records[0].mmr_leaf_index);
    assert_eq!(escalations[0].mmr_leaf_index, 0);

    // (4) Segundo escalonamento deve avançar a raiz do MMR e incrementar mmr_leaf_index
    let err2 = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("segundo bias drift TFLN fora do envelope também deve falhar fechado");
    assert_eq!(err2.code, PhotonicRejectionCode::RejectedBiasDrift);
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);

    let root_after_second = gate.photonic_mmr_root();
    assert_ne!(root_after_second, root_after_first);
    let escalations_after_second = gate.ring6_photonic_escalations();
    let records_after_second = gate.photonic_evidence_records();
    assert_eq!(escalations_after_second.len(), 2);
    assert_eq!(records_after_second.len(), 2);
    assert_eq!(escalations_after_second[1].mmr_leaf_index, 1);
    assert_eq!(
        escalations_after_second[1].evidence_hash,
        *records_after_second[1].envelope.record_hash.as_bytes()
    );
}

#[tokio::test]
async fn test_incomplete_descriptor_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (gate, _provider) = build_governed_gate(Arc::clone(&sink), &envelope);

    let mut act = fixture_act();
    act.chiplet_id.clear();

    let err = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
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
    let expected_commitment = act.route_commitment(&envelope.wavelength_id, &envelope.switch_port);

    // Passo 2: Gate ActionGate (ContainmentGate + SafetyPlane nominal + gNMI <= 100 ms + assinador V1/H5)
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (gate, _provider) = build_governed_gate(Arc::clone(&sink), &envelope);

    // Passo 3: Sink PhotonicFinalitySink + ExecutionHandle SINGLE_USE + evidência V1/H5
    let outcome = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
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

    // Passo 4: Emissão e verificação de FinalityReceipt e evidência V1/H5
    assert_eq!(outcome.receipt.act_id, act.act_id);
    assert_eq!(outcome.receipt.handle_id, outcome.handle.handle_id);
    assert_eq!(outcome.receipt.policy_epoch, envelope.current_policy_epoch);
    assert_eq!(
        outcome.receipt.safety_plane_epoch,
        envelope.safety_plane_epoch
    );
    assert_eq!(outcome.receipt.route_commitment, expected_commitment);
    assert_eq!(outcome.evidence.mmr_leaf_index, 0);
    assert_eq!(gate.photonic_evidence_records().len(), 1);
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
    let (gate, provider) = build_governed_gate(Arc::clone(&sink), &envelope);

    let nominal_gnmi = || GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-01".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - 25_000_000,
        pre_fec_ber_e12: 12,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: 4,
        measured_power_mw: 250,
        measured_temp_c: 64,
        hardware_fingerprint: envelope.expected_fingerprint,
    };

    // REJECTED_EXPIRED_DESCRIPTOR
    let mut expired_act = fixture_act();
    expired_act.freshness_ns = envelope.now_ns - envelope.max_freshness_window_ns - 1;
    let err = gate
        .authorize_photonic_act_with_evidence(&expired_act, &envelope)
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedExpiredDescriptor);

    // REJECTED_POWER_BOUND
    let mut power_act = fixture_act();
    power_act.power_bound_mw = envelope.max_power_bound_mw + 50;
    let err = gate
        .authorize_photonic_act_with_evidence(&power_act, &envelope)
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedPowerBound);

    // REJECTED_TELEMETRY_MISSING
    provider.disconnect_gnmi();
    let err = gate
        .authorize_photonic_act_with_evidence(&fixture_act(), &envelope)
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedTelemetryMissing);

    // REJECTED_FINGERPRINT_MISMATCH
    let mut bad_fp = nominal_gnmi();
    bad_fp.hardware_fingerprint = Digest32::blake3(b"test:photonic:hw-fp", b"tampered-chiplet");
    provider.set_gnmi_sample(bad_fp);
    let err = gate
        .authorize_photonic_act_with_evidence(&fixture_act(), &envelope)
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedFingerprintMismatch);

    // REJECTED_LINK_DEGRADATION
    let mut degraded = nominal_gnmi();
    degraded.pre_fec_ber_e12 = envelope.max_link_ber_e12 + 1;
    degraded.baseline_ber_e12 = envelope.max_link_ber_e12 + 1;
    provider.set_gnmi_sample(degraded);
    let err = gate
        .authorize_photonic_act_with_evidence(&fixture_act(), &envelope)
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedLinkDegradation);

    // REJECTED_INVALID_RECEIPT quando SafetyPlane está em veto (E-stop ativo)
    let halted_safety = Arc::new(NominalPhotonicSafetyPlaneClient {
        signing_key: SigningKey::from_bytes(&[0x5Au8; 32]),
        seq: AtomicU64::new(1),
        nominal: false,
    });
    let signer = fixture_policy_signer();
    let trust = fixture_policy_trust_store(&signer);
    let bundle = build_signed_photonic_policy_bundle(
        &signer,
        &fixture_policy_rules(),
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    let halted_provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let mut halted_gate = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(halted_safety)
        .with_photonic_finality_sink(Arc::clone(&sink) as Arc<dyn PhotonicFinalitySink>)
        .with_photonic_evidence_provider(halted_provider as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));
    halted_gate
        .with_photonic_policy_bundle(&bundle, trust, 1, FIXTURE_NOW_SECS)
        .expect("bundle válido deve acoplar no halted_gate");
    let err = halted_gate
        .authorize_photonic_act_with_evidence(&fixture_act(), &envelope)
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedInvalidReceipt);
    assert_eq!(sink.issued_count(), 0);
}

#[tokio::test]
async fn test_containment_gate_rejects_unsigned_or_tampered_photonic_policy_bundle() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let rules = fixture_policy_rules();
    let signer = fixture_policy_signer();
    let act = fixture_act();
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));

    // 1. Gate sem policy bundle acoplado deve falhar fechado em authorize_photonic_act_with_evidence.
    let mut unconfigured_gate = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::new(NominalPhotonicSafetyPlaneClient::nominal()))
        .with_photonic_finality_sink(Arc::clone(&sink) as Arc<dyn PhotonicFinalitySink>)
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));
    let err_missing = unconfigured_gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("ContainmentGate sem policy bundle deve falhar fechado");
    assert_eq!(
        err_missing.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );

    // 2. SignedPolicyBundle sem assinatura deve ser rejeitado (SignaturePolicy::Required).
    let mut unsigned_bundle = build_signed_photonic_policy_bundle(
        &signer,
        &rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    unsigned_bundle.signature = None;
    let err_unsigned = unconfigured_gate
        .with_photonic_policy_bundle(
            &unsigned_bundle,
            fixture_policy_trust_store(&signer),
            1,
            FIXTURE_NOW_SECS,
        )
        .err()
        .expect("bundle fotônico sem assinatura deve ser rejeitado");
    assert_eq!(
        err_unsigned.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );

    // 3. Assinatura adulterada (bit flip) deve ser rejeitada.
    let mut tampered_bundle = build_signed_photonic_policy_bundle(
        &signer,
        &rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    tampered_bundle.signature.as_mut().expect("assinado")[0] ^= 0xff;
    let err_tampered = unconfigured_gate
        .with_photonic_policy_bundle(
            &tampered_bundle,
            fixture_policy_trust_store(&signer),
            1,
            FIXTURE_NOW_SECS,
        )
        .err()
        .expect("bundle fotônico com assinatura adulterada deve ser rejeitado");
    assert_eq!(
        err_tampered.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );

    // 4. Assinante não confiável (rogue signer) deve ser rejeitado.
    let rogue_signer = SigningKey::from_bytes(&[0x99u8; 32]);
    let rogue_bundle = build_signed_photonic_policy_bundle(
        &rogue_signer,
        &rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    let err_rogue = unconfigured_gate
        .with_photonic_policy_bundle(
            &rogue_bundle,
            fixture_policy_trust_store(&signer),
            1,
            FIXTURE_NOW_SECS,
        )
        .err()
        .expect("bundle assinado por chave não confiável deve ser rejeitado");
    assert_eq!(
        err_rogue.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );

    // 5. Rollback de versão (`version < min_version`) deve ser rejeitado.
    let valid_bundle = build_signed_photonic_policy_bundle(
        &signer,
        &rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    let err_rollback = unconfigured_gate
        .with_photonic_policy_bundle(
            &valid_bundle,
            fixture_policy_trust_store(&signer),
            3,
            FIXTURE_NOW_SECS,
        )
        .err()
        .expect("rollback de versão do policy bundle deve ser rejeitado");
    assert_eq!(
        err_rollback.code,
        PhotonicRejectionCode::RejectedStalePolicy
    );

    // 6. Bundle que expira antes do instante de execução (`envelope.now_ns`) deve falhar fechado.
    let expiring_bundle = build_signed_photonic_policy_bundle(
        &signer,
        &rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 5,
    );
    unconfigured_gate
        .with_photonic_policy_bundle(
            &expiring_bundle,
            fixture_policy_trust_store(&signer),
            1,
            FIXTURE_NOW_SECS,
        )
        .expect("bundle ainda válido no momento da carga");
    let mut future_envelope = envelope.clone();
    future_envelope.now_ns = ((FIXTURE_NOW_SECS + 10) as u64) * 1_000_000_000;
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-01".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: future_envelope.now_ns - 25_000_000,
        pre_fec_ber_e12: 12,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: 4,
        measured_power_mw: 250,
        measured_temp_c: 64,
        hardware_fingerprint: future_envelope.expected_fingerprint,
    });
    let mut future_act = act.clone();
    future_act.freshness_ns = future_envelope.now_ns - 50_000_000;
    let err_expired = unconfigured_gate
        .authorize_photonic_act_with_evidence(&future_act, &future_envelope)
        .await
        .expect_err("bundle expirado no instante da autorização deve falhar fechado");
    assert_eq!(err_expired.code, PhotonicRejectionCode::RejectedStalePolicy);

    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_containment_gate_rejects_disallowed_data_class() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (gate, _provider) = build_governed_gate(Arc::clone(&sink), &envelope);

    let mut act = fixture_act();
    act.data_class = "raw-unclassified-secrets".into();

    let err = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("data_class fora da allowlist deve falhar fechado");
    assert_eq!(err.code, PhotonicRejectionCode::RejectedDataClassNotAllowed);
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_containment_gate_discriminates_ietf_204_205_and_optical_lane_profiles() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));

    // 1. Policy bundle permitindo apenas IETF-204 e Optical-Lane-Activation rejeita IETF-205.
    let restricted_rules = PhotonicPolicyRules::from_value(serde_json::json!({
        "schema": PHOTONIC_POLICY_SCHEMA,
        "policy_epoch": 12,
        "allowed_tenants": ["tenant-alpha"],
        "allowed_data_classes": ["confidential", "tensor-egress"],
        "power_bound_mw": 400,
        "thermal_bound_c": 85,
        "allowed_ietf_profiles": ["IETF-204", "Optical-Lane-Activation"],
        "max_freshness_secs": 1,
        "revoked_device_ids": []
    }))
    .expect("regras restritas válidas");
    let restricted_provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let restricted_gate = build_gate_with_policy_rules(Arc::clone(&sink), &restricted_rules)
        .with_photonic_evidence_provider(restricted_provider as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));

    let mut act_205 = fixture_act();
    act_205.ietf_profile = PhotonicIetfProfile::Ietf205OpticalTensorEgress;
    act_205.data_class = "tensor-egress".into();
    let err_205 = restricted_gate
        .authorize_photonic_act_with_evidence(&act_205, &envelope)
        .await
        .expect_err("IETF-205 fora da allowlist do policy bundle deve falhar fechado");
    assert_eq!(
        err_205.code,
        PhotonicRejectionCode::RejectedIetfProfileNotAllowed
    );

    // 2. Profile IETF-204 (Wavelength Retune) rejeita wavelength fora da banda óptica padrão (1260..=1625 nm).
    let mut act_204_bad_wl = fixture_act();
    act_204_bad_wl.ietf_profile = PhotonicIetfProfile::Ietf204WavelengthRetune;
    act_204_bad_wl.act_type = OpticalActType::ReconfigureOpticalRoute;
    act_204_bad_wl.wavelength_nm = 532;
    let err_204_wl = restricted_gate
        .authorize_photonic_act_with_evidence(&act_204_bad_wl, &envelope)
        .await
        .expect_err("IETF-204 com comprimento de onda fora da banda óptica deve falhar fechado");
    assert_eq!(
        err_204_wl.code,
        PhotonicRejectionCode::RejectedIetfProfileNotAllowed
    );
    assert_eq!(sink.issued_count(), 0);

    // 3. Todos os 3 perfis válidos propagam o perfil real ao PhotonicH5BundleV1 (nunca string estática)
    //    e passam no verificador externo canônico Rust `photonic-h5-verifier`.
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let full_gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));

    let verifier_bin = external_verifier_bin();

    let cases = [
        (
            PhotonicIetfProfile::Ietf204WavelengthRetune,
            OpticalActType::ReconfigureOpticalRoute,
            "confidential",
            "nonce-ietf-204-001",
            "IETF-204",
        ),
        (
            PhotonicIetfProfile::Ietf205OpticalTensorEgress,
            OpticalActType::ActivateOpticalLink,
            "tensor-egress",
            "nonce-ietf-205-001",
            "IETF-205",
        ),
        (
            PhotonicIetfProfile::OpticalLaneActivation,
            OpticalActType::ActivateOpticalLink,
            "confidential",
            "nonce-optical-lane-001",
            "Optical-Lane-Activation",
        ),
    ];

    for (profile, act_type, data_class, nonce, expected_profile_str) in cases {
        let mut act = fixture_act();
        act.ietf_profile = profile;
        act.act_type = act_type;
        act.data_class = data_class.into();
        act.nonce = nonce.into();

        let governed = full_gate
            .authorize_photonic_act_with_evidence(&act, &envelope)
            .await
            .unwrap_or_else(|e| panic!("perfil {expected_profile_str} válido deve passar: {e}"));
        let bundle = full_gate
            .export_photonic_h5_bundle(&act, &envelope, &governed)
            .expect("exportação de bundle H5 deve ter sucesso com assinador configurado");

        assert_eq!(bundle.profile, expected_profile_str);
        assert_eq!(bundle.descriptor.ietf_profile, profile);
        assert_ne!(bundle.profile, "IETF-204/205/Optical-Lane");

        let bundle_json = serde_json::to_string(&bundle).expect("serializar bundle H5");
        let (ok, verdict) = invoke_photonic_h5_verifier(
            verifier_bin,
            &bundle_json,
            &["--trusted-pubkey-hex", &bundle.public_key_hex],
        );
        assert!(
            ok && verdict["status"] == "PASS",
            "verificador externo H5 deve aprovar perfil {expected_profile_str}: {verdict}"
        );
    }
    assert_eq!(sink.consumed_count(), 3);
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("deve resolver raiz do workspace Cargo")
}

fn external_verifier_bin() -> &'static Path {
    static EXTERNAL_VERIFIER_BIN: OnceLock<PathBuf> = OnceLock::new();
    EXTERNAL_VERIFIER_BIN
        .get_or_init(|| {
            let root = workspace_root();
            let manifest_path = root.join("verification/crates/photonic-h5-verifier/Cargo.toml");
            assert!(
                manifest_path.is_file(),
                "manifesto do verificador externo ausente em {}",
                manifest_path.display()
            );

            let output = Command::new(env!("CARGO"))
                .current_dir(&root)
                .args([
                    "build",
                    "-p",
                    "photonic-h5-verifier",
                    "--locked",
                    "--message-format=json",
                ])
                .output()
                .expect("falha ao invocar cargo build -p photonic-h5-verifier");
            assert!(
                output.status.success(),
                "falha ao compilar o binário independente photonic-h5-verifier: {}",
                String::from_utf8_lossy(&output.stderr)
            );

            let stdout =
                String::from_utf8(output.stdout).expect("saída JSON do cargo deve ser UTF-8");
            for line in stdout.lines() {
                if let Ok(msg) = serde_json::from_str::<Value>(line) {
                    if msg.get("reason").and_then(Value::as_str) == Some("compiler-artifact")
                        && msg
                            .get("target")
                            .and_then(|t| t.get("name"))
                            .and_then(Value::as_str)
                            == Some("photonic-h5-verifier")
                    {
                        if let Some(exe) = msg.get("executable").and_then(Value::as_str) {
                            let bin_path = PathBuf::from(exe);
                            assert!(
                                bin_path.is_file(),
                                "binário compilado photonic-h5-verifier não encontrado em {}",
                                bin_path.display()
                            );
                            return bin_path;
                        }
                    }
                }
            }
            panic!("cargo build não retornou o caminho do executável photonic-h5-verifier");
        })
        .as_path()
}

fn invoke_photonic_h5_verifier(
    verifier_bin: &Path,
    payload: &str,
    extra_args: &[&str],
) -> (bool, Value) {
    let mut cmd = Command::new(verifier_bin);
    cmd.args(["--bundle", "-"]);
    for arg in extra_args {
        cmd.arg(arg);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("invocar binário canônico photonic-h5-verifier");
    if let Some(mut stdin) = child.stdin.take() {
        // Quando o verificador encerra cedo na validação de CLI (ex.: TRUSTED_PUBKEY_MISSING),
        // o pipe de stdin pode fechar antes da escrita concluir (ErrorKind::BrokenPipe).
        if let Err(err) = stdin.write_all(payload.as_bytes()) {
            assert_eq!(
                err.kind(),
                ErrorKind::BrokenPipe,
                "erro inesperado ao escrever bundle H5 no stdin: {err}"
            );
        }
    }
    let output = child.wait_with_output().expect("aguardar verificador H5");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let verdict: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "saída JSON inválida do verificador ({e}): stdout={stdout} stderr={}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.success(), verdict)
}

/// Mock de streaming gNMI (100 ms) + network tap de I/O para testes fail-closed do Commit 3.
struct MockPhotonicEvidenceProvider {
    gnmi_sample: Mutex<Option<GnmiTelemetrySample>>,
    tamper_tap_route: Mutex<Option<String>>,
    omit_tap_fingerprint: Mutex<bool>,
}

impl MockPhotonicEvidenceProvider {
    fn nominal(envelope: &PhotonicPolicyEnvelope) -> Self {
        Self {
            gnmi_sample: Mutex::new(Some(GnmiTelemetrySample {
                stream_id: "gnmi-stream-cpo-01".into(),
                cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
                sampled_at_ns: envelope.now_ns - 25_000_000, // 25 ms atrás (<= 100 ms)
                pre_fec_ber_e12: 12,
                baseline_ber_e12: 10,
                observation_window_secs: 86_400,
                tfln_bias_drift_mv: 4,
                measured_power_mw: 250,
                measured_temp_c: 64,
                hardware_fingerprint: envelope.expected_fingerprint,
            })),
            tamper_tap_route: Mutex::new(None),
            omit_tap_fingerprint: Mutex::new(false),
        }
    }

    fn disconnect_gnmi(&self) {
        *self.gnmi_sample.lock().unwrap() = None;
    }

    fn set_gnmi_sample(&self, sample: GnmiTelemetrySample) {
        *self.gnmi_sample.lock().unwrap() = Some(sample);
    }

    fn tamper_io_tap_route(&self, rogue_route: impl Into<String>) {
        *self.tamper_tap_route.lock().unwrap() = Some(rogue_route.into());
    }
}

impl PhotonicEvidenceProvider for MockPhotonicEvidenceProvider {
    fn latest_gnmi_sample(
        &self,
        _act: &OpticalCandidateAct,
        _envelope: &PhotonicPolicyEnvelope,
    ) -> Result<Option<GnmiTelemetrySample>, PhotonicFinalityError> {
        Ok(self.gnmi_sample.lock().unwrap().clone())
    }

    fn capture_io_fingerprint(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
        receipt: &FinalityReceipt,
    ) -> Result<Option<OpticalIoFingerprint>, PhotonicFinalityError> {
        if *self.omit_tap_fingerprint.lock().unwrap() {
            return Ok(None);
        }
        let mut fp = OpticalIoFingerprint::reconciled(
            "optical-tap-east-04",
            act,
            envelope,
            receipt,
            envelope.now_ns,
        );
        if let Some(rogue_route) = self.tamper_tap_route.lock().unwrap().clone() {
            fp.route = rogue_route.clone();
            fp.egress_digest = OpticalIoFingerprint::expected_egress_digest(
                &rogue_route,
                &fp.tenant,
                &fp.wavelength_id,
                &fp.switch_port,
            );
        }
        Ok(Some(fp))
    }
}

#[tokio::test]
async fn test_missing_or_stale_gnmi_telemetry_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let gate =
        build_gate(Arc::clone(&sink)).with_photonic_evidence_provider(
            Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>
        );

    // 1. Desligar/interromper o stream gNMI (100 ms) -> REJECTED_TELEMETRY_MISSING e zero handles.
    provider.disconnect_gnmi();
    let act = fixture_act();
    let err_off = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("stream gNMI desligado deve falhar fechado com REJECTED_TELEMETRY_MISSING");
    assert_eq!(
        err_off.code,
        PhotonicRejectionCode::RejectedTelemetryMissing
    );
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);

    // 2. Amostra gNMI stale (>100 ms) -> REJECTED_TELEMETRY_MISSING e zero handles.
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-01".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - GNMI_MAX_AGE_NS - 1, // 100 ms + 1 ns
        pre_fec_ber_e12: 12,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: 4,
        measured_power_mw: 250,
        measured_temp_c: 64,
        hardware_fingerprint: envelope.expected_fingerprint,
    });
    let err_stale = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("amostra gNMI stale (>100 ms) deve falhar fechado");
    assert_eq!(
        err_stale.code,
        PhotonicRejectionCode::RejectedTelemetryMissing
    );
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_io_fingerprint_mismatch_rejected_and_valid_reconciled_in_h5() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));

    // 1. Divergência no network tap -> REJECTED_FINGERPRINT_MISMATCH + auditoria gravada em V1/H5.
    provider.tamper_io_tap_route("fabric-rogue:mirror->external-tap");
    let mut act_mismatch = fixture_act();
    act_mismatch.nonce = "nonce-1tbps-tap-mismatch".into();
    let err = gate
        .authorize_photonic_act_with_evidence(&act_mismatch, &envelope)
        .await
        .expect_err("divergência de fingerprint de I/O deve falhar fechado");
    assert_eq!(err.code, PhotonicRejectionCode::RejectedFingerprintMismatch);
    assert_eq!(gate.photonic_evidence_records().len(), 1);
    assert_eq!(
        gate.photonic_evidence_records()[0].envelope.kind,
        "photonic.io_fingerprint.mismatch"
    );

    // 2. Network tap reconciliado -> autorização completa e evidência V1/H5 assinada no MmrLog.
    let clean_provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let clean_gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(
            Arc::clone(&clean_provider) as Arc<dyn PhotonicEvidenceProvider>
        )
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));
    let mut act_ok = fixture_act();
    act_ok.nonce = "nonce-1tbps-tap-reconciled".into();
    let governed = clean_gate
        .authorize_photonic_act_with_evidence(&act_ok, &envelope)
        .await
        .expect("fingerprint de I/O reconciliado deve ser aceito e ancorado em V1/H5");

    assert_eq!(governed.io_fingerprint.route, act_ok.route);
    assert_eq!(governed.io_fingerprint.tenant, act_ok.tenant);
    assert_eq!(
        governed.io_fingerprint.wavelength_id,
        envelope.wavelength_id
    );
    assert_eq!(governed.io_fingerprint.switch_port, envelope.switch_port);
    assert_eq!(
        governed.io_fingerprint.receipt_digest,
        governed.receipt.digest()
    );
    assert_eq!(governed.evidence.envelope.kind, "photonic.finality.v1_h5");
    assert_eq!(governed.evidence.envelope.subject, act_ok.digest());
    assert_ne!(governed.evidence.h5_root, Digest32::ZERO);
    assert_eq!(governed.evidence.public_key_hex.len(), 64);
    assert_eq!(governed.evidence.signature_hex.len(), 128);
    assert_eq!(
        clean_gate.photonic_mmr_root(),
        Some(governed.evidence.mmr_root)
    );
}

#[tokio::test]
async fn test_prefec_ber_tripwire_escalates_to_l2_l3_ring6() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));

    // 1. Série temporal com pre-FEC BER subindo 12x em 24h (>1 década/dia) -> L2 + REJECTED_LINK_DEGRADATION.
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-01".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - 10_000_000,
        pre_fec_ber_e12: 120,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: 3,
        measured_power_mw: 240,
        measured_temp_c: 65,
        hardware_fingerprint: envelope.expected_fingerprint,
    });
    let act = fixture_act();
    let err_l2 = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("PHOT-I12 (>1 década/dia) deve falhar fechado com REJECTED_LINK_DEGRADATION");
    assert_eq!(err_l2.code, PhotonicRejectionCode::RejectedLinkDegradation);
    assert_eq!(
        err_l2.degradation_tier,
        Some(PhotonicDegradationTier::L2ControlledDegradation)
    );
    let esc_l2 = err_l2
        .ring6_escalation
        .as_deref()
        .expect("PHOT-I12 deve registrar escalonamento L2 em Ring 6");
    assert_eq!(
        esc_l2.act_type,
        OpticalActType::Ring6LinkDegradationEscalation
    );
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);

    // 2. Tendência severa (>= 2 décadas/dia, ex.: 15x em 3h) -> L3 (quarentena do enlace).
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-01".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - 10_000_000,
        pre_fec_ber_e12: 150,
        baseline_ber_e12: 10,
        observation_window_secs: 10_800, // 3 horas -> 14 * 86_400 = 1_209_600 >= 99 * 10_800
        tfln_bias_drift_mv: 3,
        measured_power_mw: 240,
        measured_temp_c: 65,
        hardware_fingerprint: envelope.expected_fingerprint,
    });
    let err_l3 = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("PHOT-I12 severo deve escalar para L3 (quarentena)");
    assert_eq!(err_l3.code, PhotonicRejectionCode::RejectedLinkDegradation);
    assert_eq!(
        err_l3.degradation_tier,
        Some(PhotonicDegradationTier::L3LinkQuarantine)
    );
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);

    // Confirmar registro na fila Ring 6 e em V1/H5 (MmrLog) com marcação L2 e L3.
    let escalations = gate.ring6_photonic_escalations();
    assert_eq!(escalations.len(), 2);
    let records = gate.photonic_evidence_records();
    assert_eq!(records.len(), 2);
    assert_eq!(
        records[0].ring6_escalation_tier,
        Some(PhotonicDegradationTier::L2ControlledDegradation)
    );
    assert_eq!(
        records[1].ring6_escalation_tier,
        Some(PhotonicDegradationTier::L3LinkQuarantine)
    );
}

#[tokio::test]
async fn test_external_h5_verifier_rederives_authorization_and_rejects_tampering() {
    // Passo 0: Garante isolamento de TCB — Cargo.toml do verificador canônico não depende de arkhe-kernel nem de arkhe-core.
    let verifier_manifest_path =
        workspace_root().join("verification/crates/photonic-h5-verifier/Cargo.toml");
    let manifest_raw = std::fs::read_to_string(&verifier_manifest_path).unwrap_or_else(|err| {
        panic!(
            "manifesto do verificador externo ausente em {}: {err}",
            verifier_manifest_path.display()
        )
    });
    assert!(
        !manifest_raw.contains("arkhe-kernel"),
        "verification/crates/photonic-h5-verifier/Cargo.toml não pode depender de arkhe-kernel"
    );
    assert!(
        !manifest_raw.contains("arkhe-core"),
        "verification/crates/photonic-h5-verifier/Cargo.toml não pode depender de arkhe-core"
    );
    assert!(
        !manifest_raw.contains("PhotonicFinalitySink"),
        "verification/crates/photonic-h5-verifier/Cargo.toml não pode referenciar PhotonicFinalitySink"
    );
    for required_dep in ["serde_json", "blake3", "ed25519-dalek"] {
        assert!(
            manifest_raw.contains(required_dep),
            "dependência obrigatória ausente em verification/crates/photonic-h5-verifier/Cargo.toml: {required_dep}"
        );
    }

    // Passo 1: Proposta OpticalCandidateAct ("Ativar link óptico de 1 Tbps")
    let envelope = fixture_envelope();
    let act = fixture_act();
    let expected_commitment = act.route_commitment(&envelope.wavelength_id, &envelope.switch_port);

    // Passo 2: Gate ActionGate (ContainmentGate + SafetyPlane nominal + stream gNMI 100 ms)
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));

    // Passos 3..6: Sink PhotonicFinalitySink + ExecutionHandle SINGLE_USE -> FinalityReceipt ->
    // Evidência gNMI (100 ms) + Fingerprint de I/O (network tap) em V1/H5 + Reconciliação Ring 6 (PHOT-I12 e bias drift)
    let governed = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect("walking skeleton completo (passos 1..6) deve ser autorizado e reconciliado em H5");

    assert_eq!(governed.handle.semantics, HandleSemantics::SingleUse);
    assert_eq!(governed.receipt.route_commitment, expected_commitment);
    assert_eq!(governed.evidence.envelope.kind, "photonic.finality.v1_h5");
    assert_eq!(sink.issued_count(), 1);
    assert_eq!(sink.consumed_count(), 1);
    assert!(gate.ring6_photonic_escalations().is_empty());

    // Exportar pacote H5 canônico assinado com Ed25519
    let bundle = gate
        .export_photonic_h5_bundle(&act, &envelope, &governed)
        .expect("exportação do pacote H5 com assinador configurado deve ter sucesso");
    let bundle_json = serde_json::to_string_pretty(&bundle).expect("serializar PhotonicH5BundleV1");

    let verifier_bin = external_verifier_bin();
    let trusted_pubkey_hex = bundle.public_key_hex.clone();
    let run_verifier_with_args = |payload: &str, extra_args: &[&str]| -> (bool, Value) {
        invoke_photonic_h5_verifier(verifier_bin, payload, extra_args)
    };
    let run_verifier = |payload: &str| -> (bool, Value) {
        run_verifier_with_args(payload, &["--trusted-pubkey-hex", &trusted_pubkey_hex])
    };

    // Passo 7a: Sem âncora externa (--trusted-pubkey-hex / --trusted-pubkey-file) deve falhar fechado
    let (ok_no_anchor, v_no_anchor) = run_verifier_with_args(&bundle_json, &[]);
    assert!(
        !ok_no_anchor && v_no_anchor["status"] == "FAIL_CLOSED",
        "verificador sem âncora externa obrigatória deve falhar fechado: {v_no_anchor}"
    );
    assert!(
        v_no_anchor["rejection_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|c| c == "TRUSTED_PUBKEY_MISSING")),
        "esperado código TRUSTED_PUBKEY_MISSING: {v_no_anchor}"
    );

    // Passo 7a-bis: Invocação real do verificador externo com --trusted-pubkey-hex no caminho válido -> exit 0 + PASS
    let (ok, verdict) = run_verifier(&bundle_json);
    assert!(
        ok,
        "verificador externo deve aprovar o bundle H5 real: {verdict}"
    );
    assert_eq!(verdict["schema"], PHOTONIC_H5_VERDICT_SCHEMA);
    assert_eq!(verdict["status"], "PASS");
    assert_eq!(verdict["act_digest_hex"], bundle.act_digest_hex);
    assert_eq!(
        verdict["route_commitment_hex"],
        bundle.finality_receipt.route_commitment_hex
    );
    assert_eq!(verdict["h5_root_hex"], bundle.h5_root_hex);

    // Passo 7a-ter: Bundle autoassinado com chave atacante (0x99 * 32) deve ser rejeitado com UNTRUSTED_SIGNER_PUBKEY
    let attacker_sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let attacker_provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let attacker_gate = build_gate(Arc::clone(&attacker_sink))
        .with_photonic_evidence_provider(
            Arc::clone(&attacker_provider) as Arc<dyn PhotonicEvidenceProvider>
        )
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x99u8; 32]));
    let attacker_governed = attacker_gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect("gate atacante emite bundle autoassinado");
    let attacker_bundle = attacker_gate
        .export_photonic_h5_bundle(&act, &envelope, &attacker_governed)
        .expect("exportação de bundle autoassinado pelo atacante");
    let (ok_attacker, v_attacker) = run_verifier(&serde_json::to_string(&attacker_bundle).unwrap());
    assert!(
        !ok_attacker && v_attacker["status"] == "FAIL_CLOSED",
        "bundle autoassinado por chave atacante deve falhar fechado: {v_attacker}"
    );
    assert!(
        v_attacker["rejection_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|c| c == "UNTRUSTED_SIGNER_PUBKEY")),
        "esperado código UNTRUSTED_SIGNER_PUBKEY: {v_attacker}"
    );

    // Passo 7a-quater: Chave confiável divergente fornecida via --trusted-pubkey-hex deve falhar fechado
    let wrong_pubkey_hex = SigningKey::from_bytes(&[0x11u8; 32])
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let (ok_wrong_pin, v_wrong_pin) =
        run_verifier_with_args(&bundle_json, &["--trusted-pubkey-hex", &wrong_pubkey_hex]);
    assert!(!ok_wrong_pin && v_wrong_pin["status"] == "FAIL_CLOSED");
    assert!(
        v_wrong_pin["rejection_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|c| c == "UNTRUSTED_SIGNER_PUBKEY")),
        "esperado código UNTRUSTED_SIGNER_PUBKEY: {v_wrong_pin}"
    );

    // Passo 7a-quinquies: Expiração descriptor.freshness_ns > gnmi_evidence.observed_at_now_ns
    // e idade acima de MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS devem falhar fechado com FRESHNESS_EXPIRED
    let mut tampered_freshness = bundle.clone();
    tampered_freshness.descriptor.freshness_ns =
        tampered_freshness.gnmi_evidence.observed_at_now_ns + 1;
    let (ok_fresh, v_fresh) = run_verifier(&serde_json::to_string(&tampered_freshness).unwrap());
    assert!(!ok_fresh && v_fresh["status"] == "FAIL_CLOSED");
    assert!(
        v_fresh["rejection_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|c| c == "FRESHNESS_EXPIRED")),
        "esperado código FRESHNESS_EXPIRED para timestamp futuro: {v_fresh}"
    );

    let mut aged_freshness = bundle.clone();
    aged_freshness.descriptor.freshness_ns =
        aged_freshness.gnmi_evidence.observed_at_now_ns - MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS - 1;
    let (ok_aged, v_aged) = run_verifier(&serde_json::to_string(&aged_freshness).unwrap());
    assert!(!ok_aged && v_aged["status"] == "FAIL_CLOSED");
    assert!(
        v_aged["rejection_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|c| c == "FRESHNESS_EXPIRED")),
        "esperado código FRESHNESS_EXPIRED para descriptor.freshness_ns antigo: {v_aged}"
    );

    // Passo 7a-sexies: Descritor com idade acima do teto máximo (freshness_ns = 1) deve falhar fechado
    let mut tampered_stale_freshness = bundle.clone();
    tampered_stale_freshness.descriptor.freshness_ns = 1;
    let (ok_stale_fresh, v_stale_fresh) =
        run_verifier(&serde_json::to_string(&tampered_stale_freshness).unwrap());
    assert!(!ok_stale_fresh && v_stale_fresh["status"] == "FAIL_CLOSED");
    assert!(
        v_stale_fresh["rejection_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|c| c == "FRESHNESS_EXPIRED")),
        "esperado código FRESHNESS_EXPIRED para descritor antigo (freshness_ns=1): {v_stale_fresh}"
    );

    // Passo 7b: Adulterações obrigatórias devem falhar fechado (exit != 0 + FAIL_CLOSED)
    let mut tampered_wl = bundle.clone();
    tampered_wl.descriptor.wavelength_nm += 1;
    let (ok_wl, v_wl) = run_verifier(&serde_json::to_string(&tampered_wl).unwrap());
    assert!(!ok_wl && v_wl["status"] == "FAIL_CLOSED");

    let mut tampered_epoch = bundle.clone();
    tampered_epoch.descriptor.policy_epoch += 1;
    let (ok_ep, v_ep) = run_verifier(&serde_json::to_string(&tampered_epoch).unwrap());
    assert!(!ok_ep && v_ep["status"] == "FAIL_CLOSED");

    let mut tampered_nonce = bundle.clone();
    tampered_nonce.descriptor.nonce = "nonce-adulterado".into();
    let (ok_n, v_n) = run_verifier(&serde_json::to_string(&tampered_nonce).unwrap());
    assert!(!ok_n && v_n["status"] == "FAIL_CLOSED");

    let mut tampered_rc = bundle.clone();
    tampered_rc.finality_receipt.route_commitment_hex = "f".repeat(64);
    let (ok_rc, v_rc) = run_verifier(&serde_json::to_string(&tampered_rc).unwrap());
    assert!(!ok_rc && v_rc["status"] == "FAIL_CLOSED");

    let mut tampered_fp = bundle.clone();
    tampered_fp.io_fingerprint.route = "fabric-rogue:exfil".into();
    let (ok_fp, v_fp) = run_verifier(&serde_json::to_string(&tampered_fp).unwrap());
    assert!(!ok_fp && v_fp["status"] == "FAIL_CLOSED");

    let mut tampered_gnmi = bundle.clone();
    tampered_gnmi.gnmi_evidence.sampled_at_ns = envelope.now_ns - GNMI_MAX_AGE_NS - 5_000;
    let (ok_gnmi, v_gnmi) = run_verifier(&serde_json::to_string(&tampered_gnmi).unwrap());
    assert!(!ok_gnmi && v_gnmi["status"] == "FAIL_CLOSED");

    let mut tampered_sig = bundle.clone();
    let flipped = if tampered_sig.signature_hex.starts_with('a') {
        'b'
    } else {
        'a'
    };
    tampered_sig
        .signature_hex
        .replace_range(0..1, &flipped.to_string());
    let (ok_sig, v_sig) = run_verifier(&serde_json::to_string(&tampered_sig).unwrap());
    assert!(!ok_sig && v_sig["status"] == "FAIL_CLOSED");

    // Passo 7c: Campo desconhecido e chave JSON duplicada devem falhar fechado
    let mut with_unknown: Value = serde_json::to_value(&bundle).expect("converter bundle em Value");
    with_unknown
        .as_object_mut()
        .expect("objeto raiz")
        .insert("extra_rogue_field".to_string(), serde_json::json!(true));
    let (ok_unk, v_unk) = run_verifier(&serde_json::to_string(&with_unknown).unwrap());
    assert!(!ok_unk && v_unk["status"] == "FAIL_CLOSED");

    let compact_json = serde_json::to_string(&bundle).expect("serializar bundle compacto");
    let with_duplicate = format!(
        "{{\"h5_root_hex\":\"{}\",{}",
        "c".repeat(64),
        &compact_json[1..]
    );
    let (ok_dup, v_dup) = run_verifier(&with_duplicate);
    assert!(!ok_dup && v_dup["status"] == "FAIL_CLOSED");
}

#[tokio::test]
async fn test_unconfigured_photonic_evidence_signer_fails_closed() {
    let envelope = fixture_envelope();
    let act = fixture_act();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));

    // Gate criado via ContainmentGate::new sem with_photonic_evidence_signer deve falhar fechado.
    let unconfigured_gate =
        build_gate(Arc::clone(&sink)).with_photonic_evidence_provider(
            Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>
        );
    assert!(
        unconfigured_gate
            .photonic_evidence_verifying_key()
            .is_none(),
        "ContainmentGate::new não pode inicializar chave de assinatura hardcoded"
    );
    assert!(
        unconfigured_gate.photonic_verifying_key_hex().is_none(),
        "photonic_verifying_key_hex deve ser None quando o assinador não foi configurado"
    );

    let err_auth = unconfigured_gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err(
            "authorize_photonic_act_with_evidence sem assinador configurado deve falhar fechado",
        );
    assert_eq!(err_auth.code, PhotonicRejectionCode::RejectedInvalidReceipt);
    assert_eq!(
        sink.issued_count(),
        0,
        "nenhum handle deve ser emitido quando o assinador H5 não está configurado"
    );
    assert_eq!(sink.consumed_count(), 0);
    assert!(
        unconfigured_gate.photonic_evidence_records().is_empty(),
        "nenhum registro V1/H5 deve ser gravado sem assinador configurado"
    );

    // Mesmo com um PhotonicGovernedOutcome válido de outro gate, export_photonic_h5_bundle
    // deve recusar exportar sem assinador configurado.
    let signed_sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let signed_gate = build_gate(Arc::clone(&signed_sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));
    let governed = signed_gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect("gate com assinador configurado deve autorizar normalmente");

    let err_export = unconfigured_gate
        .export_photonic_h5_bundle(&act, &envelope, &governed)
        .expect_err("export_photonic_h5_bundle sem assinador configurado deve falhar fechado");
    assert_eq!(
        err_export.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );
}

struct ControlledDelaySafetyPlaneClient {
    inner: NominalPhotonicSafetyPlaneClient,
    fail_pre_dispatch: std::sync::atomic::AtomicBool,
    pre_dispatch_calls: AtomicU64,
    yield_on_async: bool,
}

impl ControlledDelaySafetyPlaneClient {
    fn new(fail_pre_dispatch: bool, yield_on_async: bool) -> Self {
        Self {
            inner: NominalPhotonicSafetyPlaneClient::nominal(),
            fail_pre_dispatch: std::sync::atomic::AtomicBool::new(fail_pre_dispatch),
            pre_dispatch_calls: AtomicU64::new(0),
            yield_on_async,
        }
    }

    fn set_fail_pre_dispatch(&self, fail: bool) {
        self.fail_pre_dispatch.store(fail, Ordering::SeqCst);
    }

    fn pre_dispatch_calls(&self) -> u64 {
        self.pre_dispatch_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl CapabilityChecker for ControlledDelaySafetyPlaneClient {
    async fn check_capability(
        &self,
        principal: &str,
        action: &str,
        scope: &str,
        now: u64,
    ) -> GateDecision {
        self.inner
            .check_capability(principal, action, scope, now)
            .await
    }
}

#[async_trait]
impl SafetyPlaneClient for ControlledDelaySafetyPlaneClient {
    async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        if self.yield_on_async {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        self.inner.fetch_status().await
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &PreDispatchActuatorCommand,
    ) -> Result<PreDispatchClampResult, SafetyClientError> {
        self.inner.check_pre_dispatch_clamp(cmd).await
    }

    fn verify_signed_receipt(
        &self,
        receipt: &SignedSafetyReceipt,
    ) -> Result<(), SafetyClientError> {
        self.inner.verify_signed_receipt(receipt)
    }

    async fn pre_dispatch(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        self.pre_dispatch_calls.fetch_add(1, Ordering::SeqCst);
        if self.yield_on_async {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        if self.fail_pre_dispatch.load(Ordering::SeqCst) {
            return Err(SafetyClientError::Rejected(
                "pre_dispatch vetado pelo SafetyPlane de teste".into(),
            ));
        }
        self.inner
            .pre_dispatch(intent_digest, action, principal)
            .await
    }

    async fn record_post_execution(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        self.inner
            .record_post_execution(intent_digest, authorization_ref, outcome)
            .await
    }

    fn pre_dispatch_blocking(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        self.pre_dispatch_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_pre_dispatch.load(Ordering::SeqCst) {
            return Err(SafetyClientError::Rejected(
                "pre_dispatch vetado pelo SafetyPlane de teste".into(),
            ));
        }
        self.inner
            .pre_dispatch_blocking(intent_digest, action, principal)
    }

    fn record_post_execution_blocking(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        self.inner
            .record_post_execution_blocking(intent_digest, authorization_ref, outcome)
    }
}

#[tokio::test]
async fn test_authorize_photonic_act_rolls_back_reservation_on_pre_dispatch_veto() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let safety = Arc::new(ControlledDelaySafetyPlaneClient::new(true, false));
    let signer = fixture_policy_signer();
    let trust = fixture_policy_trust_store(&signer);
    let bundle = build_signed_photonic_policy_bundle(
        &signer,
        &fixture_policy_rules(),
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let mut gate = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::clone(&safety) as Arc<dyn SafetyPlaneClient>)
        .with_photonic_finality_sink(Arc::clone(&sink) as Arc<dyn PhotonicFinalitySink>)
        .with_photonic_evidence_provider(provider as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));
    gate.with_photonic_policy_bundle(&bundle, trust, 1, FIXTURE_NOW_SECS)
        .expect("bundle de política válido");

    let mut act = fixture_act();
    act.nonce = "nonce-pre-dispatch-rollback-01".into();

    let err_veto = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err(
            "veto de SafetyPlane::pre_dispatch deve bloquear authorize_photonic_act_with_evidence",
        );
    assert_eq!(err_veto.code, PhotonicRejectionCode::RejectedInvalidReceipt);
    assert_eq!(safety.pre_dispatch_calls(), 1);
    assert_eq!(
        sink.commit_count(),
        0,
        "sink.commit_execution não pode ser chamado quando SafetyPlane::pre_dispatch veta"
    );

    // Recupera SafetyPlane: como a falha ocorreu ANTES de sink.commit_execution, o rollback RAII
    // da reserva pré-commit permite a execução nominal subsequente exatamente 1 vez.
    safety.set_fail_pre_dispatch(false);
    let outcome = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect(
            "authorize_photonic_act_with_evidence nominal após recuperação de pre_dispatch deve passar",
        );
    assert_eq!(safety.pre_dispatch_calls(), 2);
    assert_eq!(sink.commit_count(), 1);
    assert_eq!(outcome.receipt.handle_id, outcome.handle.handle_id);

    // Após atuação concluída, o mesmo nonce permanece irreversivelmente consumido (SINGLE_USE).
    let replay_err = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("replay após efetivação concluída deve retornar REJECTED_REPLAY");
    assert_eq!(replay_err.code, PhotonicRejectionCode::RejectedReplay);
    assert_eq!(sink.commit_count(), 1);
}

// ============================================================================
// Coletor assíncrono gNMI (100 ms) lock-free acoplado ao ContainmentGate
// ============================================================================
#[tokio::test]
async fn test_async_gnmi_collector_wired_into_containment_gate_enforces_100ms_and_i12() {
    use arkhe_kernel::photonic_telemetry_collector::{
        LockFreePhotonicSnapshotBuffer, PhotonicCollectorSample, PhotonicTelemetryCollector,
        PhotonicTelemetryCollectorConfig, PhotonicTelemetrySource,
    };
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Duration;

    let envelope = fixture_envelope();
    let act = fixture_act();
    let expected_egress = OpticalIoFingerprint::expected_egress_digest(
        &act.route,
        &act.tenant,
        &envelope.wavelength_id,
        &envelope.switch_port,
    );

    let make_sample = |seq: u64,
                       sampled_at_ns: u64,
                       cadence_ms: u64,
                       pre_fec_ber_e12: u64,
                       observed_egress_digest: Digest32|
     -> PhotonicCollectorSample {
        PhotonicCollectorSample {
            sequence: seq,
            cadence_ms,
            sampled_at_ns,
            pre_fec_ber_e12,
            baseline_ber_e12: 10,
            observation_window_secs: 86_400,
            tfln_bias_drift_mv: 4,
            measured_power_mw: 250,
            measured_temp_c: 64,
            hardware_fingerprint: envelope.expected_fingerprint,
            observed_egress_digest,
        }
    };

    // 1) Buffer lock-free vazio acoplado ao ContainmentGate -> falha fechado com RejectedTelemetryMissing.
    let empty_buffer = Arc::new(LockFreePhotonicSnapshotBuffer::new());
    let sink_empty = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate_empty = build_gate(Arc::clone(&sink_empty))
        .with_photonic_evidence_provider(
            Arc::clone(&empty_buffer) as Arc<dyn PhotonicEvidenceProvider>
        )
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));
    let err_empty = gate_empty
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("buffer lock-free vazio deve falhar fechado no ContainmentGate");
    assert_eq!(
        err_empty.code,
        PhotonicRejectionCode::RejectedTelemetryMissing
    );
    assert!(gate_empty.photonic_evidence_records().is_empty());

    // 2) Coletor assíncrono lock-free acoplado ao ContainmentGate via with_photonic_evidence_provider.
    struct ControlledCollectorSource {
        seq: AtomicU64,
        fail_next: AtomicBool,
        next_sample: Mutex<PhotonicCollectorSample>,
    }

    #[async_trait]
    impl PhotonicTelemetrySource for ControlledCollectorSource {
        async fn sample(&self) -> Result<PhotonicCollectorSample, String> {
            if self.fail_next.load(Ordering::Acquire) {
                return Err("timeout na subscrição gNMI".into());
            }
            let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
            let mut s = *self.next_sample.lock().unwrap();
            s.sequence = seq;
            Ok(s)
        }
    }

    let nominal_sample = make_sample(
        1,
        envelope.now_ns - 20_000_000, // 20 ms atrás (<= 100 ms)
        GNMI_TELEMETRY_CADENCE_MS,
        12,
        expected_egress,
    );
    let source = Arc::new(ControlledCollectorSource {
        seq: AtomicU64::new(0),
        fail_next: AtomicBool::new(false),
        next_sample: Mutex::new(nominal_sample),
    });

    let collector_config = PhotonicTelemetryCollectorConfig::try_new(
        Duration::from_millis(10),
        "gnmi-cpo-lockfree-01",
        "optical-tap-lockfree-01",
    )
    .expect("configuração de coletor gNMI <= 100 ms deve ser válida");
    let collector = PhotonicTelemetryCollector::try_start(
        Arc::clone(&source) as Arc<dyn PhotonicTelemetrySource>,
        collector_config,
    )
    .expect("coletor gNMI com cadência <= 100 ms deve iniciar");
    let reader = collector.reader();

    tokio::time::timeout(Duration::from_secs(2), async {
        while collector
            .telemetry()
            .published_snapshots
            .load(Ordering::Relaxed)
            < 2
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("coletor assíncrono deve publicar amostras no buffer lock-free");

    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(
            Arc::new(reader.clone()) as Arc<dyn PhotonicEvidenceProvider>
        )
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));

    // 2a) Amostra nominal (<= 100 ms) + egress_digest reconciliado -> efetivado e ancorado em V1/H5.
    let outcome = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect(
            "coletor lock-free acoplado ao ContainmentGate deve autorizar amostra válida <= 100 ms",
        );
    assert_eq!(outcome.gnmi_sample.stream_id, "gnmi-cpo-lockfree-01");
    assert_eq!(outcome.io_fingerprint.tap_id, "optical-tap-lockfree-01");
    assert_eq!(outcome.io_fingerprint.egress_digest, expected_egress);
    assert_eq!(outcome.evidence.mmr_leaf_index, 0);
    assert_eq!(gate.photonic_evidence_records().len(), 1);

    // 3) Corte estrito de 100 ms: amostra com 101 ms de idade (que passaria em política de 250 ms)
    // deve ser rejeitada fail-closed pelo ContainmentGate com RejectedTelemetryMissing.
    let stale_101ms = make_sample(
        10,
        envelope.now_ns - 101_000_000,
        GNMI_TELEMETRY_CADENCE_MS,
        12,
        expected_egress,
    );
    *source.next_sample.lock().unwrap() = stale_101ms;
    let published_before = collector
        .telemetry()
        .published_snapshots
        .load(Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(2), async {
        while collector
            .telemetry()
            .published_snapshots
            .load(Ordering::Relaxed)
            <= published_before + 1
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("coletor deve publicar amostra obsoleta de 101 ms");

    let mut act_stale = fixture_act();
    act_stale.nonce = "nonce-lockfree-stale-101ms".into();
    let err_stale = gate
        .authorize_photonic_act_with_evidence(&act_stale, &envelope)
        .await
        .expect_err("amostra com 101 ms deve ser rejeitada pelo corte estrito de 100 ms");
    assert_eq!(
        err_stale.code,
        PhotonicRejectionCode::RejectedTelemetryMissing
    );

    // 4) Divergência de fingerprint de I/O no network tap -> RejectedFingerprintMismatch.
    let rogue_egress = Digest32::blake3(b"TEST:ROGUE:EGRESS\0", b"hijacked-lane");
    *source.next_sample.lock().unwrap() = make_sample(
        20,
        envelope.now_ns - 15_000_000,
        GNMI_TELEMETRY_CADENCE_MS,
        12,
        rogue_egress,
    );
    let published_before = collector
        .telemetry()
        .published_snapshots
        .load(Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(2), async {
        while collector
            .telemetry()
            .published_snapshots
            .load(Ordering::Relaxed)
            <= published_before + 1
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("coletor deve publicar amostra com egress_digest divergente");

    let mut act_mismatch = fixture_act();
    act_mismatch.nonce = "nonce-lockfree-io-mismatch".into();
    let err_mismatch = gate
        .authorize_photonic_act_with_evidence(&act_mismatch, &envelope)
        .await
        .expect_err("divergência de egress_digest no tap deve falhar fechado");
    assert_eq!(
        err_mismatch.code,
        PhotonicRejectionCode::RejectedFingerprintMismatch
    );

    // 5) Tripwire PHOT-I12 (aritmética inteira u64/u128, sem f64): 10x/dia -> L2 e 100x/dia -> L3 Ring 6.
    *source.next_sample.lock().unwrap() = make_sample(
        30,
        envelope.now_ns - 10_000_000,
        GNMI_TELEMETRY_CADENCE_MS,
        100, // 10x baseline (10) em 86_400 s -> L2
        expected_egress,
    );
    let published_before = collector
        .telemetry()
        .published_snapshots
        .load(Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(2), async {
        while collector
            .telemetry()
            .published_snapshots
            .load(Ordering::Relaxed)
            <= published_before + 1
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("coletor deve publicar amostra L2 PHOT-I12");

    let mut act_l2 = fixture_act();
    act_l2.nonce = "nonce-lockfree-i12-l2".into();
    let err_l2 = gate
        .authorize_photonic_act_with_evidence(&act_l2, &envelope)
        .await
        .expect_err("PHOT-I12 >= 1 década/dia deve rejeitar com L2");
    assert_eq!(err_l2.code, PhotonicRejectionCode::RejectedLinkDegradation);
    assert_eq!(
        err_l2.degradation_tier,
        Some(PhotonicDegradationTier::L2ControlledDegradation)
    );

    *source.next_sample.lock().unwrap() = make_sample(
        40,
        envelope.now_ns - 10_000_000,
        GNMI_TELEMETRY_CADENCE_MS,
        1_000, // 100x baseline (10) em 86_400 s -> L3 Ring 6
        expected_egress,
    );
    let published_before = collector
        .telemetry()
        .published_snapshots
        .load(Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(2), async {
        while collector
            .telemetry()
            .published_snapshots
            .load(Ordering::Relaxed)
            <= published_before + 1
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("coletor deve publicar amostra L3 PHOT-I12");

    let mut act_l3 = fixture_act();
    act_l3.nonce = "nonce-lockfree-i12-l3".into();
    let err_l3 = gate
        .authorize_photonic_act_with_evidence(&act_l3, &envelope)
        .await
        .expect_err("PHOT-I12 >= 2 décadas/dia deve rejeitar com L3 Ring 6");
    assert_eq!(err_l3.code, PhotonicRejectionCode::RejectedLinkDegradation);
    assert_eq!(
        err_l3.degradation_tier,
        Some(PhotonicDegradationTier::L3LinkQuarantine)
    );
    assert_eq!(gate.ring6_photonic_escalations().len(), 2);

    // 6) Falha na fonte gNMI coloca o leitor lock-free em modo fail-closed no ContainmentGate.
    source.fail_next.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(2), async {
        while collector.telemetry().source_errors.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("coletor deve registrar erro na fonte gNMI");

    let mut act_after_err = fixture_act();
    act_after_err.nonce = "nonce-lockfree-source-err".into();
    let err_source = gate
        .authorize_photonic_act_with_evidence(&act_after_err, &envelope)
        .await
        .expect_err("falha na fonte gNMI deve falhar fechado no ContainmentGate");
    assert_eq!(
        err_source.code,
        PhotonicRejectionCode::RejectedTelemetryMissing
    );
    assert!(!reader.is_healthy());

    collector.shutdown().await;
}

/// Teste consumidor ponta a ponta do verificador externo canônico em Rust
/// (`verification/crates/photonic-h5-verifier`) contra pacotes `PhotonicH5BundleV1`
/// (`arkhe-photonic-h5-bundle/v1`) emitidos diretamente por
/// `ContainmentGate::export_photonic_h5_bundle`.
///
/// Valida isolamento de TCB mínimo, veredito `PASS` nos três perfis IETF canônicos
/// (`IETF-204`, `IETF-205`, `Optical-Lane-Activation`) e rejeição *fail-closed* sob
/// telemetria gNMI > 100 ms, violação do tripwire `PHOT-I12`, adulteração de assinatura,
/// chave confiável ausente/divergente, divergência de `io_fingerprint` e campo desconhecido.
#[tokio::test]
async fn test_canonical_rust_verifier_validates_containment_gate_h5_bundle_and_rejects_gnmi_or_i12_tampering(
) {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");

    // 1. Garante isolamento de TCB mínimo no Cargo.toml do verificador externo Rust.
    let verifier_manifest = std::fs::read_to_string(
        workspace_root.join("verification/crates/photonic-h5-verifier/Cargo.toml"),
    )
    .expect("ler Cargo.toml do verificador photonic-h5-verifier");
    assert!(
        !verifier_manifest.contains("arkhe-core")
            && !verifier_manifest.contains("arkhe-kernel")
            && !verifier_manifest.contains("PhotonicFinalitySink"),
        "TCB do photonic-h5-verifier não pode depender de arkhe-core, arkhe-kernel ou PhotonicFinalitySink"
    );

    // 2. Compila uma única vez (OnceLock) o binário independente `photonic-h5-verifier`.
    let verifier_bin = external_verifier_bin();

    // 3. Caminho nominal nos 3 perfis IETF canônicos emitidos pelo ContainmentGate.
    let signer = SigningKey::from_bytes(&[0x5Au8; 32]);
    let trusted_pubkey_hex = hex::encode(signer.verifying_key().as_bytes());
    let mut nominal_bundle_value: Option<serde_json::Value> = None;
    let mut nominal_bundle_struct: Option<arkhe_core::photonic::PhotonicH5BundleV1> = None;

    for (idx, (profile, act_type, data_class, expected_profile)) in [
        (
            PhotonicIetfProfile::Ietf204WavelengthRetune,
            OpticalActType::ReconfigureOpticalRoute,
            "confidential",
            "IETF-204",
        ),
        (
            PhotonicIetfProfile::Ietf205OpticalTensorEgress,
            OpticalActType::ActivateOpticalLink,
            "tensor-egress",
            "IETF-205",
        ),
        (
            PhotonicIetfProfile::OpticalLaneActivation,
            OpticalActType::ActivateOpticalLink,
            "confidential",
            "Optical-Lane-Activation",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let envelope = fixture_envelope();
        let sink = Arc::new(AssertivePhotonicFinalitySink::new(
            envelope.current_policy_epoch,
            envelope.safety_plane_epoch,
            envelope.now_ns,
        ));
        let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
        let gate = build_gate(Arc::clone(&sink))
            .with_photonic_evidence_provider(provider as Arc<dyn PhotonicEvidenceProvider>)
            .with_photonic_evidence_signer(signer.clone());

        let mut act = fixture_act();
        act.act_id = format!("act-rust-verifier-e2e-{idx}");
        act.nonce = format!("nonce-rust-verifier-e2e-{idx:04}");
        act.ietf_profile = profile;
        act.act_type = act_type;
        act.data_class = data_class.into();

        let governed = gate
            .authorize_photonic_act_with_evidence(&act, &envelope)
            .await
            .unwrap_or_else(|e| panic!("perfil {expected_profile} válido deve passar: {e}"));
        let bundle = gate
            .export_photonic_h5_bundle(&act, &envelope, &governed)
            .expect("export_photonic_h5_bundle deve ter sucesso");
        let bundle_json =
            serde_json::to_string(&bundle).expect("serializar PhotonicH5BundleV1 canônico");

        let (ok, verdict) = invoke_photonic_h5_verifier(
            verifier_bin,
            &bundle_json,
            &["--trusted-pubkey-hex", &trusted_pubkey_hex],
        );
        assert!(
            ok && verdict["status"] == "PASS",
            "verificador Rust deveria retornar PASS para perfil {expected_profile}: {verdict}"
        );
        assert_eq!(
            verdict["schema"],
            "arkhe-photonic-h5-verification-verdict/v1"
        );
        assert_eq!(verdict["bundle_schema"], "arkhe-photonic-h5-bundle/v1");
        assert_eq!(verdict["act_digest_hex"], bundle.act_digest_hex);
        assert_eq!(verdict["h5_root_hex"], bundle.h5_root_hex);

        if nominal_bundle_value.is_none() {
            nominal_bundle_value = Some(
                serde_json::to_value(&bundle).expect("converter PhotonicH5BundleV1 para JSON"),
            );
            nominal_bundle_struct = Some(bundle);
        }
    }

    let base_bundle = nominal_bundle_value.expect("bundle nominal construído");
    let base_bundle_struct = nominal_bundle_struct.expect("struct nominal construída");

    // 4a. gNMI stale (> 100 ms) deve falhar fechado.
    let mut stale_gnmi = base_bundle.clone();
    let sampled_at = stale_gnmi["gnmi_evidence"]["sampled_at_ns"]
        .as_u64()
        .expect("sampled_at_ns");
    stale_gnmi["gnmi_evidence"]["observed_at_now_ns"] = serde_json::json!(sampled_at + 150_000_000);
    let (ok_stale, v_stale) = invoke_photonic_h5_verifier(
        verifier_bin,
        &serde_json::to_string(&stale_gnmi).unwrap(),
        &["--trusted-pubkey-hex", &trusted_pubkey_hex],
    );
    assert!(
        !ok_stale && v_stale["status"] == "FAIL_CLOSED",
        "gNMI > 100 ms (stale) deve retornar FAIL_CLOSED: {v_stale}"
    );

    // 4b. gNMI cadence_ms > 100 ms deve falhar fechado.
    let mut slow_cadence = base_bundle.clone();
    slow_cadence["gnmi_evidence"]["cadence_ms"] = serde_json::json!(150);
    let (ok_cadence, v_cadence) = invoke_photonic_h5_verifier(
        verifier_bin,
        &serde_json::to_string(&slow_cadence).unwrap(),
        &["--trusted-pubkey-hex", &trusted_pubkey_hex],
    );
    assert!(
        !ok_cadence && v_cadence["status"] == "FAIL_CLOSED",
        "cadence_ms > 100 ms deve retornar FAIL_CLOSED: {v_cadence}"
    );

    // 4c. Violação do tripwire PHOT-I12 (pre-FEC BER >= 1 década/dia) deve falhar fechado.
    let mut i12_violated = base_bundle.clone();
    let baseline = i12_violated["gnmi_evidence"]["baseline_ber_e12"]
        .as_u64()
        .expect("baseline_ber_e12");
    i12_violated["gnmi_evidence"]["pre_fec_ber_e12"] = serde_json::json!(baseline * 10);
    let (ok_i12, v_i12) = invoke_photonic_h5_verifier(
        verifier_bin,
        &serde_json::to_string(&i12_violated).unwrap(),
        &["--trusted-pubkey-hex", &trusted_pubkey_hex],
    );
    assert!(
        !ok_i12 && v_i12["status"] == "FAIL_CLOSED",
        "violação PHOT-I12 deve retornar FAIL_CLOSED: {v_i12}"
    );

    // 4d. Adulteração de signature_hex deve falhar fechado.
    let mut bad_sig = base_bundle.clone();
    bad_sig["signature_hex"] = serde_json::json!("ff".repeat(64));
    let (ok_sig, v_sig) = invoke_photonic_h5_verifier(
        verifier_bin,
        &serde_json::to_string(&bad_sig).unwrap(),
        &["--trusted-pubkey-hex", &trusted_pubkey_hex],
    );
    assert!(
        !ok_sig && v_sig["status"] == "FAIL_CLOSED",
        "signature_hex adulterada deve retornar FAIL_CLOSED: {v_sig}"
    );

    // 4e. Chave pública confiável divergente -> UNTRUSTED_SIGNER_PUBKEY.
    let wrong_pubkey_hex = hex::encode(
        SigningKey::from_bytes(&[0x99u8; 32])
            .verifying_key()
            .as_bytes(),
    );
    let (ok_wrong_key, v_wrong_key) = invoke_photonic_h5_verifier(
        verifier_bin,
        &serde_json::to_string(&base_bundle).unwrap(),
        &["--trusted-pubkey-hex", &wrong_pubkey_hex],
    );
    assert!(
        !ok_wrong_key
            && v_wrong_key["status"] == "FAIL_CLOSED"
            && v_wrong_key["rejection_codes"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|c| c == "UNTRUSTED_SIGNER_PUBKEY")),
        "chave confiável divergente deve retornar UNTRUSTED_SIGNER_PUBKEY: {v_wrong_key}"
    );

    // 4f. Chave pública confiável ausente -> TRUSTED_PUBKEY_MISSING.
    let (ok_no_key, v_no_key) = invoke_photonic_h5_verifier(
        verifier_bin,
        &serde_json::to_string(&base_bundle).unwrap(),
        &[],
    );
    assert!(
        !ok_no_key
            && v_no_key["status"] == "FAIL_CLOSED"
            && v_no_key["rejection_codes"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|c| c == "TRUSTED_PUBKEY_MISSING")),
        "ausência de chave confiável deve retornar TRUSTED_PUBKEY_MISSING: {v_no_key}"
    );

    // 4g. Adulteração de io_fingerprint e campo desconhecido injetado devem falhar fechado.
    let mut bad_io = base_bundle.clone();
    bad_io["io_fingerprint"]["egress_digest_hex"] = serde_json::json!("aa".repeat(32));
    let (ok_io, v_io) = invoke_photonic_h5_verifier(
        verifier_bin,
        &serde_json::to_string(&bad_io).unwrap(),
        &["--trusted-pubkey-hex", &trusted_pubkey_hex],
    );
    assert!(
        !ok_io && v_io["status"] == "FAIL_CLOSED",
        "io_fingerprint adulterado deve retornar FAIL_CLOSED: {v_io}"
    );

    let mut extra_field = base_bundle;
    extra_field
        .as_object_mut()
        .unwrap()
        .insert("unexpected_field".to_string(), serde_json::json!(true));
    let (ok_extra, v_extra) = invoke_photonic_h5_verifier(
        verifier_bin,
        &serde_json::to_string(&extra_field).unwrap(),
        &["--trusted-pubkey-hex", &trusted_pubkey_hex],
    );
    assert!(
        !ok_extra && v_extra["status"] == "FAIL_CLOSED",
        "campo desconhecido deve retornar FAIL_CLOSED: {v_extra}"
    );

    // 4h-4k. Bundles re-assinados com Ed25519 válido que violam pré-condições de perfil IETF
    // e coerência temporal de finality_receipt.issued_at_ns / io_fingerprint.captured_at_ns.
    let recompute_and_sign_bundle = |mut b: arkhe_core::photonic::PhotonicH5BundleV1| -> String {
        use arkhe_core::canonical::{encode_value, CanonicalEncode};
        use arkhe_core::photonic::{
            PHOTONIC_FINALITY_RECEIPT_DOMAIN, PHOTONIC_H5_ANCHOR_DOMAIN,
            PHOTONIC_IO_FINGERPRINT_DOMAIN, PHOTONIC_RING6_CHAIN_DOMAIN,
            PHOTONIC_V1_H5_EVIDENCE_DOMAIN, PHOTONIC_V1_H5_RECONCILIATION_ROUTE,
        };

        b.profile = b.descriptor.ietf_profile.as_str().to_string();
        let act_digest = b.descriptor.digest();
        b.act_digest_hex = act_digest.to_hex();

        let route_commitment = b.descriptor.route_commitment(
            &b.finality_receipt.wavelength_id,
            &b.finality_receipt.switch_port,
        );
        b.finality_receipt.route_commitment_hex = route_commitment.to_hex();

        let receipt_digest = Digest32::blake3(
            PHOTONIC_FINALITY_RECEIPT_DOMAIN,
            &encode_value(&serde_json::json!({
                "act_id": b.finality_receipt.act_id,
                "handle_id": b.finality_receipt.handle_id,
                "policy_epoch": b.finality_receipt.policy_epoch,
                "safety_plane_epoch": b.finality_receipt.safety_plane_epoch,
                "route_commitment": b.finality_receipt.route_commitment_hex,
                "wavelength_id": b.finality_receipt.wavelength_id,
                "switch_port": b.finality_receipt.switch_port,
                "route": b.finality_receipt.route,
                "tenant": b.finality_receipt.tenant,
                "issued_at_ns": b.finality_receipt.issued_at_ns,
            })),
        );
        b.receipt_digest_hex = receipt_digest.to_hex();
        b.io_fingerprint.receipt_digest_hex = b.receipt_digest_hex.clone();

        let fp_digest = Digest32::blake3(
            PHOTONIC_IO_FINGERPRINT_DOMAIN,
            &encode_value(&serde_json::json!({
                "tap_id": b.io_fingerprint.tap_id,
                "route": b.io_fingerprint.route,
                "tenant": b.io_fingerprint.tenant,
                "wavelength_id": b.io_fingerprint.wavelength_id,
                "switch_port": b.io_fingerprint.switch_port,
                "egress_digest": b.io_fingerprint.egress_digest_hex,
                "receipt_digest": b.io_fingerprint.receipt_digest_hex,
                "captured_at_ns": b.io_fingerprint.captured_at_ns,
            })),
        );
        b.io_fingerprint.fingerprint_digest_hex = fp_digest.to_hex();

        let ring6_digest = Digest32::blake3(
            PHOTONIC_RING6_CHAIN_DOMAIN,
            &encode_value(&serde_json::json!({
                "escalation_path": b.ring6_chain.escalation_path,
                "reconciliation_route": b.ring6_chain.reconciliation_route,
                "verdict": b.ring6_chain.verdict,
                "prefec_ber_status": b.ring6_chain.prefec_ber_status,
                "bias_drift_status": b.ring6_chain.bias_drift_status,
                "policy_epoch": b.ring6_chain.policy_epoch,
                "safety_plane_epoch": b.ring6_chain.safety_plane_epoch,
                "sample_digest_hex": b.gnmi_evidence.sample_digest_hex,
                "fingerprint_digest_hex": b.io_fingerprint.fingerprint_digest_hex,
                "receipt_digest_hex": b.receipt_digest_hex,
            })),
        );
        b.ring6_chain.chain_digest_hex = ring6_digest.to_hex();

        let payload_digest = Digest32::blake3(
            PHOTONIC_V1_H5_EVIDENCE_DOMAIN,
            &encode_value(&serde_json::json!({
                "kind": b.v1_envelope.kind,
                "act_digest": b.act_digest_hex,
                "policy_epoch": b.finality_receipt.policy_epoch,
                "safety_plane_epoch": b.finality_receipt.safety_plane_epoch,
                "gnmi_sample_digest": b.gnmi_evidence.sample_digest_hex,
                "io_fingerprint_digest": b.io_fingerprint.fingerprint_digest_hex,
                "receipt_digest": b.receipt_digest_hex,
                "ring6_escalation_tier": serde_json::Value::Null,
                "reconciliation_route": PHOTONIC_V1_H5_RECONCILIATION_ROUTE,
            })),
        );
        let policy_digest = Digest32::blake3(
            PHOTONIC_V1_H5_EVIDENCE_DOMAIN,
            &encode_value(&serde_json::json!({
                "current_policy_epoch": b.finality_receipt.policy_epoch,
                "safety_plane_epoch": b.finality_receipt.safety_plane_epoch,
                "wavelength_id": b.finality_receipt.wavelength_id,
                "switch_port": b.finality_receipt.switch_port,
            })),
        );
        let causal_parents = vec![
            b.gnmi_evidence.sample_digest_hex.clone(),
            b.receipt_digest_hex.clone(),
            b.io_fingerprint.fingerprint_digest_hex.clone(),
        ];
        let record_hash = Digest32::blake3(
            PHOTONIC_V1_H5_EVIDENCE_DOMAIN,
            &encode_value(&serde_json::json!({
                "kind": b.v1_envelope.kind,
                "subject": b.act_digest_hex,
                "payload_digest": payload_digest.to_hex(),
                "policy_digest": policy_digest.to_hex(),
                "causal_parents": causal_parents,
            })),
        );
        b.v1_envelope.subject_hex = b.act_digest_hex.clone();
        b.v1_envelope.payload_digest_hex = payload_digest.to_hex();
        b.v1_envelope.policy_digest_hex = policy_digest.to_hex();
        b.v1_envelope.causal_parents_hex = causal_parents;
        b.v1_envelope.record_hash_hex = record_hash.to_hex();

        let h5_root = Digest32::blake3(
            PHOTONIC_H5_ANCHOR_DOMAIN,
            &encode_value(&serde_json::json!({
                "v1_record_hash": b.v1_envelope.record_hash_hex,
                "mmr_leaf_index": b.mmr_leaf_index,
                "mmr_root": b.mmr_root_hex,
                "policy_epoch": b.finality_receipt.policy_epoch,
                "safety_plane_epoch": b.finality_receipt.safety_plane_epoch,
                "reconciliation_route": PHOTONIC_V1_H5_RECONCILIATION_ROUTE,
            })),
        );
        b.h5_root_hex = h5_root.to_hex();

        let canonical_bytes = b.canonical_bytes();
        b.bundle_digest_hex = b.compute_bundle_digest().to_hex();
        b.signature_hex = hex::encode(signer.sign(&canonical_bytes).to_bytes());
        serde_json::to_string(&b).expect("serializar PhotonicH5BundleV1 re-assinado")
    };

    // Sanidade: bundle nominal re-assinado passa integralmente no verificador Rust.
    let (ok_resigned, v_resigned) = invoke_photonic_h5_verifier(
        verifier_bin,
        &recompute_and_sign_bundle(base_bundle_struct.clone()),
        &["--trusted-pubkey-hex", &trusted_pubkey_hex],
    );
    assert!(
        ok_resigned && v_resigned["status"] == "PASS",
        "bundle nominal re-assinado deve passar: {v_resigned}"
    );

    // 4h. Bundle assinado IETF-204 fora de 1260..=1625 nm deve retornar IETF_PROFILE_NOT_ALLOWED.
    for bad_wavelength in [1259u32, 1626u32] {
        let mut bad_wl_bundle = base_bundle_struct.clone();
        bad_wl_bundle.descriptor.ietf_profile = PhotonicIetfProfile::Ietf204WavelengthRetune;
        bad_wl_bundle.descriptor.act_type = OpticalActType::ReconfigureOpticalRoute;
        bad_wl_bundle.descriptor.wavelength_nm = bad_wavelength;
        let (ok_wl, v_wl) = invoke_photonic_h5_verifier(
            verifier_bin,
            &recompute_and_sign_bundle(bad_wl_bundle),
            &["--trusted-pubkey-hex", &trusted_pubkey_hex],
        );
        assert!(
            !ok_wl
                && v_wl["status"] == "FAIL_CLOSED"
                && v_wl["rejection_codes"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|c| c == "IETF_PROFILE_NOT_ALLOWED")),
            "IETF-204 com wavelength_nm={bad_wavelength} deve retornar IETF_PROFILE_NOT_ALLOWED: {v_wl}"
        );
    }

    // 4i. Bundle assinado Optical-Lane-Activation com RECONFIGURE_OPTICAL_ROUTE -> IETF_PROFILE_NOT_ALLOWED.
    let mut bad_ola_bundle = base_bundle_struct.clone();
    bad_ola_bundle.descriptor.ietf_profile = PhotonicIetfProfile::OpticalLaneActivation;
    bad_ola_bundle.descriptor.act_type = OpticalActType::ReconfigureOpticalRoute;
    let (ok_ola, v_ola) = invoke_photonic_h5_verifier(
        verifier_bin,
        &recompute_and_sign_bundle(bad_ola_bundle),
        &["--trusted-pubkey-hex", &trusted_pubkey_hex],
    );
    assert!(
        !ok_ola
            && v_ola["status"] == "FAIL_CLOSED"
            && v_ola["rejection_codes"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|c| c == "IETF_PROFILE_NOT_ALLOWED")),
        "Optical-Lane-Activation com RECONFIGURE_OPTICAL_ROUTE deve retornar IETF_PROFILE_NOT_ALLOWED: {v_ola}"
    );

    // 4j. finality_receipt.issued_at_ns fora de [freshness_ns, observed_at_now_ns + GNMI_MAX_AGE_NS] -> TIMESTAMP_INCOHERENT.
    let freshness_ns = base_bundle_struct.descriptor.freshness_ns;
    let sampled_at_ns = base_bundle_struct.gnmi_evidence.sampled_at_ns;
    let observed_now_ns = base_bundle_struct.gnmi_evidence.observed_at_now_ns;
    for bad_issued_at in [freshness_ns - 1, observed_now_ns + GNMI_MAX_AGE_NS + 1] {
        let mut bad_rcpt_ts = base_bundle_struct.clone();
        bad_rcpt_ts.finality_receipt.issued_at_ns = bad_issued_at;
        let (ok_ts, v_ts) = invoke_photonic_h5_verifier(
            verifier_bin,
            &recompute_and_sign_bundle(bad_rcpt_ts),
            &["--trusted-pubkey-hex", &trusted_pubkey_hex],
        );
        assert!(
            !ok_ts
                && v_ts["status"] == "FAIL_CLOSED"
                && v_ts["rejection_codes"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|c| c == "TIMESTAMP_INCOHERENT")),
            "issued_at_ns={bad_issued_at} fora da janela temporal deve retornar TIMESTAMP_INCOHERENT: {v_ts}"
        );
    }

    // 4k. io_fingerprint.captured_at_ns fora de [max(freshness_ns, sampled_at_ns), observed_at_now_ns + GNMI_MAX_AGE_NS] -> TIMESTAMP_INCOHERENT.
    for bad_captured_at in [
        freshness_ns - 1,
        sampled_at_ns - 1,
        observed_now_ns + GNMI_MAX_AGE_NS + 1,
    ] {
        let mut bad_tap_ts = base_bundle_struct.clone();
        bad_tap_ts.io_fingerprint.captured_at_ns = bad_captured_at;
        let (ok_tap, v_tap) = invoke_photonic_h5_verifier(
            verifier_bin,
            &recompute_and_sign_bundle(bad_tap_ts),
            &["--trusted-pubkey-hex", &trusted_pubkey_hex],
        );
        assert!(
            !ok_tap
                && v_tap["status"] == "FAIL_CLOSED"
                && v_tap["rejection_codes"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|c| c == "TIMESTAMP_INCOHERENT")),
            "captured_at_ns={bad_captured_at} fora da janela temporal deve retornar TIMESTAMP_INCOHERENT: {v_tap}"
        );
    }
}

#[tokio::test]
async fn test_authorize_photonic_act_requires_gnmi_and_v1_h5_evidence_end_to_end() {
    let envelope = fixture_envelope();
    let act = fixture_act();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));

    // 1. Sem PhotonicEvidenceProvider (gNMI <= 100 ms), falha fechado com RejectedTelemetryMissing.
    let gate_no_provider = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x61u8; 32]));
    let err_no_provider = gate_no_provider
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("efetivação fotônica sem provedor gNMI deve falhar fechado");
    assert_eq!(
        err_no_provider.code,
        PhotonicRejectionCode::RejectedTelemetryMissing
    );
    assert_eq!(sink.issued_count(), 0);
    assert!(gate_no_provider.photonic_evidence_records().is_empty());

    // 2. Com provedor gNMI mas sem assinador Ed25519 V1/H5, falha fechado com RejectedInvalidReceipt.
    let provider_no_signer = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let gate_no_signer = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(provider_no_signer as Arc<dyn PhotonicEvidenceProvider>);
    let err_no_signer = gate_no_signer
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("efetivação fotônica sem assinador Ed25519 V1/H5 deve falhar fechado");
    assert_eq!(
        err_no_signer.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );
    assert_eq!(sink.issued_count(), 0);
    assert!(gate_no_signer.photonic_evidence_records().is_empty());

    // 3. Com telemetria gNMI > 100 ms (101 ms), falha fechado com RejectedTelemetryMissing.
    let (gate, provider) = build_governed_gate(Arc::clone(&sink), &envelope);
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-stale-e2e".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - (GNMI_MAX_AGE_NS + 1_000_000),
        pre_fec_ber_e12: 12,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: 4,
        measured_power_mw: 250,
        measured_temp_c: 64,
        hardware_fingerprint: envelope.expected_fingerprint,
    });
    let err_stale = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("amostra gNMI acima de 100 ms deve bloquear a efetivação");
    assert_eq!(
        err_stale.code,
        PhotonicRejectionCode::RejectedTelemetryMissing
    );
    assert_eq!(sink.issued_count(), 0);

    // 4. Fluxo completo nominal: gNMI <= 100 ms + PHOT-I12 nominal + io_fingerprint + V1/H5 MMR.
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-fresh-e2e".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - 20_000_000,
        pre_fec_ber_e12: 12,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: 4,
        measured_power_mw: 250,
        measured_temp_c: 64,
        hardware_fingerprint: envelope.expected_fingerprint,
    });
    assert!(gate.photonic_mmr_root().is_none());
    let governed = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect("efetivação fotônica com gNMI <= 100 ms e evidência V1/H5 deve suceder");
    assert_eq!(governed.handle.semantics, HandleSemantics::SingleUse);
    assert_eq!(governed.receipt.handle_id, governed.handle.handle_id);
    assert_eq!(governed.gnmi_sample.stream_id, "gnmi-stream-fresh-e2e");
    assert_eq!(governed.evidence.mmr_leaf_index, 0);
    assert_eq!(gate.photonic_mmr_root(), Some(governed.evidence.mmr_root));
    assert_eq!(gate.photonic_evidence_records().len(), 1);
    assert_eq!(sink.issued_count(), 1);
    assert_eq!(sink.consumed_count(), 1);
}

#[tokio::test]
async fn test_collector_config_rejects_fail_open_or_cadence_above_100ms() {
    use arkhe_kernel::photonic_telemetry_collector::{
        PhotonicCollectorSample, PhotonicTelemetryCollector, PhotonicTelemetryCollectorConfig,
        PhotonicTelemetrySource,
    };
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    // 1. Cadência nula (0 ms) e cadências > 100 ms (100 ms + 1 ns, 101 ms, 250 ms) devem falhar fechado.
    for invalid_interval in [
        Duration::ZERO,
        Duration::from_millis(GNMI_TELEMETRY_CADENCE_MS) + Duration::from_nanos(1),
        Duration::from_millis(GNMI_TELEMETRY_CADENCE_MS + 1),
        Duration::from_millis(250),
    ] {
        let err = PhotonicTelemetryCollectorConfig::try_new(
            invalid_interval,
            "gnmi-stream-hardened",
            "optical-tap-hardened",
        )
        .expect_err("cadência nula ou > 100 ms deve ser rejeitada por PhotonicTelemetryCollectorConfig::try_new");
        assert_eq!(err.code, PhotonicRejectionCode::RejectedTelemetryMissing);
    }

    // 2. stream_id ou tap_id vazios também devem ser rejeitados fail-closed.
    let err_empty_stream = PhotonicTelemetryCollectorConfig::try_new(
        Duration::from_millis(GNMI_TELEMETRY_CADENCE_MS),
        "   ",
        "optical-tap-hardened",
    )
    .expect_err("stream_id vazio deve ser rejeitado");
    assert_eq!(
        err_empty_stream.code,
        PhotonicRejectionCode::RejectedTelemetryMissing
    );

    let err_empty_tap = PhotonicTelemetryCollectorConfig::try_new(
        Duration::from_millis(GNMI_TELEMETRY_CADENCE_MS),
        "gnmi-stream-hardened",
        "",
    )
    .expect_err("tap_id vazio deve ser rejeitado");
    assert_eq!(
        err_empty_tap.code,
        PhotonicRejectionCode::RejectedTelemetryMissing
    );

    // 3. Padrão canônico e limite exato de 100 ms são aceitos.
    let default_cfg = PhotonicTelemetryCollectorConfig::default();
    assert_eq!(
        default_cfg.poll_interval(),
        Duration::from_millis(GNMI_TELEMETRY_CADENCE_MS)
    );
    let exact_100ms = PhotonicTelemetryCollectorConfig::try_new(
        Duration::from_millis(GNMI_TELEMETRY_CADENCE_MS),
        "gnmi-stream-100ms",
        "optical-tap-100ms",
    )
    .expect("cadência exatamente igual a 100 ms deve ser aceita");
    assert_eq!(
        exact_100ms.poll_interval(),
        Duration::from_millis(GNMI_TELEMETRY_CADENCE_MS)
    );
    assert_eq!(exact_100ms.stream_id(), "gnmi-stream-100ms");
    assert_eq!(exact_100ms.tap_id(), "optical-tap-100ms");

    // 4. Sem modo fail-open: qualquer erro na fonte gNMI invalida imediatamente o buffer
    //    (fail-closed) e bloqueia authorize_photonic_act_with_evidence no ContainmentGate.
    struct FailingSource {
        fail: AtomicBool,
        sample: PhotonicCollectorSample,
    }

    #[async_trait]
    impl PhotonicTelemetrySource for FailingSource {
        async fn sample(&self) -> Result<PhotonicCollectorSample, String> {
            if self.fail.load(Ordering::Acquire) {
                return Err("erro determinístico na subscrição gNMI".into());
            }
            Ok(self.sample)
        }
    }

    let envelope = fixture_envelope();
    let act = fixture_act();
    let expected_egress = OpticalIoFingerprint::expected_egress_digest(
        &act.route,
        &act.tenant,
        &envelope.wavelength_id,
        &envelope.switch_port,
    );
    let source = Arc::new(FailingSource {
        fail: AtomicBool::new(false),
        sample: PhotonicCollectorSample {
            sequence: 1,
            cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
            sampled_at_ns: envelope.now_ns - 10_000_000,
            pre_fec_ber_e12: 12,
            baseline_ber_e12: 10,
            observation_window_secs: 86_400,
            tfln_bias_drift_mv: 4,
            measured_power_mw: 250,
            measured_temp_c: 64,
            hardware_fingerprint: envelope.expected_fingerprint,
            observed_egress_digest: expected_egress,
        },
    });

    let cfg = PhotonicTelemetryCollectorConfig::try_new(
        Duration::from_millis(10),
        "gnmi-stream-fail-closed",
        "optical-tap-fail-closed",
    )
    .expect("configuração 10 ms válida");
    let collector = PhotonicTelemetryCollector::try_start(
        Arc::clone(&source) as Arc<dyn PhotonicTelemetrySource>,
        cfg,
    )
    .expect("coletor deve iniciar com cadência 10 ms");
    let reader = collector.reader();

    tokio::time::timeout(Duration::from_secs(2), async {
        while collector
            .telemetry()
            .published_snapshots
            .load(Ordering::Relaxed)
            == 0
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("coletor deve publicar amostra nominal inicial");
    assert!(reader.is_healthy());

    // Dispara erro de fonte: o coletor deve invalidar incondicionalmente o buffer (fail-closed).
    source.fail.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(2), async {
        while collector.telemetry().source_errors.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("coletor deve registrar erro da fonte gNMI");
    assert!(
        !reader.is_healthy(),
        "erro de fonte gNMI deve sempre marcar o leitor como não saudável (fail-closed)"
    );

    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::new(reader) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x62u8; 32]));
    let err = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("ContainmentGate deve rejeitar fail-closed após erro na fonte do coletor gNMI");
    assert_eq!(err.code, PhotonicRejectionCode::RejectedTelemetryMissing);
    assert_eq!(sink.issued_count(), 0);

    collector.shutdown().await;
}

mod production_excludes_authorize_photonic_act {
    use super::{build_gate, fixture_act, fixture_envelope, AssertivePhotonicFinalitySink};
    use arkhe_core::photonic::{OpticalCandidateAct, OpticalTelemetry, PhotonicPolicyEnvelope};
    use arkhe_kernel::ContainmentGate;
    use std::sync::Arc;

    trait ProbeNoAuthorizePhotonicAct {
        fn authorize_photonic_act(
            &self,
            _act: &OpticalCandidateAct,
            _envelope: &PhotonicPolicyEnvelope,
            _telemetry: Option<&OpticalTelemetry>,
        ) -> &'static str {
            "absent_in_all_builds"
        }
    }

    impl<P: arkhe_governance::PolicyResolver> ProbeNoAuthorizePhotonicAct for ContainmentGate<P> {}

    #[test]
    fn authorize_photonic_act_is_not_exposed_in_any_build() {
        // `ContainmentGate::authorize_photonic_act` foi removido integralmente;
        // caso volte a existir como método inerente, sombrearia o trait acima.
        let envelope = fixture_envelope();
        let sink = Arc::new(AssertivePhotonicFinalitySink::new(
            envelope.current_policy_epoch,
            envelope.safety_plane_epoch,
            envelope.now_ns,
        ));
        let gate = build_gate(sink);
        let act = fixture_act();
        let marker: &'static str = gate.authorize_photonic_act(&act, &envelope, None);
        assert_eq!(marker, "absent_in_all_builds");
    }
}

/// Constrói um `PhotonicH5BundleV1` criptograficamente íntegro (AKG-CBOR-v1, BLAKE3 e
/// assinatura Ed25519 válida sob `signer`) a partir de componentes arbitrários.
///
/// Isso garante que, na matriz diferencial, a rejeição pelo binário `photonic-h5-verifier`
/// decorra exclusivamente das regras semânticas de perfil IETF ou coerência temporal —
/// de modo que remover qualquer controle no verificador faz o teste falhar imediatamente.
fn build_signed_h5_bundle_for_differential_test(
    act: &OpticalCandidateAct,
    envelope: &PhotonicPolicyEnvelope,
    gnmi_sample: &GnmiTelemetrySample,
    issued_at_ns: u64,
    captured_at_ns: u64,
    signer: &SigningKey,
) -> arkhe_core::photonic::PhotonicH5BundleV1 {
    use arkhe_core::canonical::encode_value;
    use arkhe_core::photonic::{
        PhotonicH5BundleV1, PhotonicH5GnmiView, PhotonicH5IoFingerprintView, PhotonicH5ReceiptView,
        PhotonicH5Ring6ChainView, PhotonicH5V1EnvelopeView, PHOTONIC_H5_ANCHOR_DOMAIN,
        PHOTONIC_H5_BUNDLE_SCHEMA, PHOTONIC_RING6_CHAIN_DOMAIN, PHOTONIC_V1_H5_EVIDENCE_DOMAIN,
        PHOTONIC_V1_H5_RECONCILIATION_ROUTE, RING6_PHOTONIC_ESCALATION_PATH,
    };
    use arkhe_core::CanonicalEncode as _;

    let route_commitment = act.route_commitment(&envelope.wavelength_id, &envelope.switch_port);
    let receipt = FinalityReceipt {
        act_id: act.act_id.clone(),
        handle_id: format!("hdl-diff-{}", act.nonce),
        policy_epoch: act.policy_epoch,
        safety_plane_epoch: envelope.safety_plane_epoch,
        route_commitment,
        wavelength_id: envelope.wavelength_id.clone(),
        switch_port: envelope.switch_port.clone(),
        route: act.route.clone(),
        tenant: act.tenant.clone(),
        issued_at_ns,
    };
    let io_fp = OpticalIoFingerprint::reconciled(
        "optical-tap-east-04",
        act,
        envelope,
        &receipt,
        captured_at_ns,
    );

    let act_digest = act.digest();
    let sample_digest = gnmi_sample.digest();
    let receipt_digest = receipt.digest();
    let fp_digest = io_fp.digest();

    let act_digest_hex = act_digest.to_hex();
    let sample_digest_hex = sample_digest.to_hex();
    let receipt_digest_hex = receipt_digest.to_hex();
    let fingerprint_digest_hex = fp_digest.to_hex();

    let ring6_chain_digest = Digest32::blake3(
        PHOTONIC_RING6_CHAIN_DOMAIN,
        &encode_value(&serde_json::json!({
            "escalation_path": RING6_PHOTONIC_ESCALATION_PATH,
            "reconciliation_route": PHOTONIC_V1_H5_RECONCILIATION_ROUTE,
            "verdict": "admitted",
            "prefec_ber_status": "NOMINAL",
            "bias_drift_status": "NOMINAL",
            "policy_epoch": envelope.current_policy_epoch,
            "safety_plane_epoch": envelope.safety_plane_epoch,
            "sample_digest_hex": sample_digest_hex,
            "fingerprint_digest_hex": fingerprint_digest_hex,
            "receipt_digest_hex": receipt_digest_hex,
        })),
    );

    let kind = "photonic.finality.v1_h5";
    let payload_digest = Digest32::blake3(
        PHOTONIC_V1_H5_EVIDENCE_DOMAIN,
        &encode_value(&serde_json::json!({
            "kind": kind,
            "act_digest": act_digest_hex,
            "policy_epoch": envelope.current_policy_epoch,
            "safety_plane_epoch": envelope.safety_plane_epoch,
            "gnmi_sample_digest": sample_digest_hex,
            "io_fingerprint_digest": Some(&fingerprint_digest_hex),
            "receipt_digest": Some(&receipt_digest_hex),
            "ring6_escalation_tier": Option::<&str>::None,
            "reconciliation_route": PHOTONIC_V1_H5_RECONCILIATION_ROUTE,
        })),
    );
    let policy_digest = Digest32::blake3(
        PHOTONIC_V1_H5_EVIDENCE_DOMAIN,
        &encode_value(&serde_json::json!({
            "current_policy_epoch": envelope.current_policy_epoch,
            "safety_plane_epoch": envelope.safety_plane_epoch,
            "wavelength_id": envelope.wavelength_id,
            "switch_port": envelope.switch_port,
        })),
    );
    let causal_parents_hex = vec![
        sample_digest_hex.clone(),
        receipt_digest_hex.clone(),
        fingerprint_digest_hex.clone(),
    ];
    let record_hash = Digest32::blake3(
        PHOTONIC_V1_H5_EVIDENCE_DOMAIN,
        &encode_value(&serde_json::json!({
            "kind": kind,
            "subject": act_digest_hex,
            "payload_digest": payload_digest.to_hex(),
            "policy_digest": policy_digest.to_hex(),
            "causal_parents": causal_parents_hex,
        })),
    );

    let mmr_leaf_index = 0u64;
    let mmr_root = Digest32::blake3(b"TEST:PHOTONIC:DIFF:MMR\0", record_hash.as_bytes());
    let h5_root = Digest32::blake3(
        PHOTONIC_H5_ANCHOR_DOMAIN,
        &encode_value(&serde_json::json!({
            "v1_record_hash": record_hash.to_hex(),
            "mmr_leaf_index": mmr_leaf_index,
            "mmr_root": mmr_root.to_hex(),
            "policy_epoch": envelope.current_policy_epoch,
            "safety_plane_epoch": envelope.safety_plane_epoch,
            "reconciliation_route": PHOTONIC_V1_H5_RECONCILIATION_ROUTE,
        })),
    );

    let mut bundle = PhotonicH5BundleV1 {
        schema: PHOTONIC_H5_BUNDLE_SCHEMA.to_string(),
        profile: act.ietf_profile.as_str().to_string(),
        descriptor: act.clone(),
        finality_receipt: PhotonicH5ReceiptView {
            act_id: receipt.act_id,
            handle_id: receipt.handle_id,
            policy_epoch: receipt.policy_epoch,
            safety_plane_epoch: receipt.safety_plane_epoch,
            route_commitment_hex: receipt.route_commitment.to_hex(),
            wavelength_id: receipt.wavelength_id,
            switch_port: receipt.switch_port,
            route: receipt.route,
            tenant: receipt.tenant,
            issued_at_ns: receipt.issued_at_ns,
        },
        gnmi_evidence: PhotonicH5GnmiView {
            stream_id: gnmi_sample.stream_id.clone(),
            cadence_ms: gnmi_sample.cadence_ms,
            sampled_at_ns: gnmi_sample.sampled_at_ns,
            observed_at_now_ns: envelope.now_ns,
            pre_fec_ber_e12: gnmi_sample.pre_fec_ber_e12,
            baseline_ber_e12: gnmi_sample.baseline_ber_e12,
            observation_window_secs: gnmi_sample.observation_window_secs,
            tfln_bias_drift_mv: gnmi_sample.tfln_bias_drift_mv,
            max_tfln_bias_drift_mv: envelope.max_tfln_bias_drift_mv,
            measured_power_mw: gnmi_sample.measured_power_mw,
            measured_temp_c: gnmi_sample.measured_temp_c,
            hardware_fingerprint_hex: gnmi_sample.hardware_fingerprint.to_hex(),
            sample_digest_hex,
        },
        io_fingerprint: PhotonicH5IoFingerprintView {
            tap_id: io_fp.tap_id,
            route: io_fp.route,
            tenant: io_fp.tenant,
            wavelength_id: io_fp.wavelength_id,
            switch_port: io_fp.switch_port,
            egress_digest_hex: io_fp.egress_digest.to_hex(),
            receipt_digest_hex: io_fp.receipt_digest.to_hex(),
            captured_at_ns: io_fp.captured_at_ns,
            fingerprint_digest_hex,
        },
        ring6_chain: PhotonicH5Ring6ChainView {
            escalation_path: RING6_PHOTONIC_ESCALATION_PATH.to_string(),
            reconciliation_route: PHOTONIC_V1_H5_RECONCILIATION_ROUTE.to_string(),
            verdict: "admitted".to_string(),
            prefec_ber_status: "NOMINAL".to_string(),
            bias_drift_status: "NOMINAL".to_string(),
            policy_epoch: envelope.current_policy_epoch,
            safety_plane_epoch: envelope.safety_plane_epoch,
            chain_digest_hex: ring6_chain_digest.to_hex(),
        },
        v1_envelope: PhotonicH5V1EnvelopeView {
            record_hash_hex: record_hash.to_hex(),
            kind: kind.to_string(),
            subject_hex: act_digest_hex.clone(),
            payload_digest_hex: payload_digest.to_hex(),
            policy_digest_hex: policy_digest.to_hex(),
            causal_parents_hex,
        },
        mmr_leaf_index,
        mmr_root_hex: mmr_root.to_hex(),
        h5_root_hex: h5_root.to_hex(),
        act_digest_hex,
        receipt_digest_hex,
        bundle_digest_hex: String::new(),
        public_key_hex: hex::encode(signer.verifying_key().as_bytes()),
        signature_hex: String::new(),
    };
    let canonical_bytes = bundle.canonical_bytes();
    bundle.bundle_digest_hex = bundle.compute_bundle_digest().to_hex();
    bundle.signature_hex = hex::encode(signer.sign(&canonical_bytes).to_bytes());
    bundle
}

/// Matriz de paridade diferencial entre `ContainmentGate` (kernel) e o binário externo
/// isolado `photonic-h5-verifier` para pré-condições IETF (`IETF-204`, `IETF-205`,
/// `Optical-Lane-Activation`) e coerência temporal.
///
/// Qualquer divergência entre o veredito do kernel e o veredito do verificador externo
/// (ou remoção das regras no verificador) falha este teste imediatamente.
#[tokio::test]
async fn test_differential_parity_between_containment_gate_and_photonic_h5_verifier() {
    let verifier_bin = external_verifier_bin();

    let signer = SigningKey::from_bytes(&[0x5Au8; 32]);
    let trusted_pubkey_hex = hex::encode(signer.verifying_key().as_bytes());
    let nominal_gnmi = |envelope: &PhotonicPolicyEnvelope| GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-01".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - 25_000_000,
        pre_fec_ber_e12: 12,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: 4,
        measured_power_mw: 250,
        measured_temp_c: 64,
        hardware_fingerprint: envelope.expected_fingerprint,
    };

    // 1. Paridade positiva: limites válidos de IETF-204 (1260 nm, 1625 nm), IETF-205 e Optical-Lane-Activation.
    let valid_vectors = [
        (
            "ietf204-min-1260-activate",
            PhotonicIetfProfile::Ietf204WavelengthRetune,
            OpticalActType::ActivateOpticalLink,
            1260u32,
        ),
        (
            "ietf204-max-1625-reconfigure",
            PhotonicIetfProfile::Ietf204WavelengthRetune,
            OpticalActType::ReconfigureOpticalRoute,
            1625u32,
        ),
        (
            "ietf205-reconfigure",
            PhotonicIetfProfile::Ietf205OpticalTensorEgress,
            OpticalActType::ReconfigureOpticalRoute,
            1550u32,
        ),
        (
            "optical-lane-activate",
            PhotonicIetfProfile::OpticalLaneActivation,
            OpticalActType::ActivateOpticalLink,
            1550u32,
        ),
    ];

    for (case_id, profile, act_type, wavelength_nm) in valid_vectors {
        let envelope = fixture_envelope();
        let sink = Arc::new(AssertivePhotonicFinalitySink::new(
            envelope.current_policy_epoch,
            envelope.safety_plane_epoch,
            envelope.now_ns,
        ));
        let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
        let gate = build_gate(Arc::clone(&sink))
            .with_photonic_evidence_provider(provider as Arc<dyn PhotonicEvidenceProvider>)
            .with_photonic_evidence_signer(signer.clone());

        let mut act = fixture_act();
        act.act_id = format!("act-diff-valid-{case_id}");
        act.nonce = format!("nonce-diff-valid-{case_id}");
        act.ietf_profile = profile;
        act.act_type = act_type;
        act.wavelength_nm = wavelength_nm;

        let kernel_res = gate
            .authorize_photonic_act_with_evidence(&act, &envelope)
            .await;
        let governed = kernel_res.unwrap_or_else(|e| {
            panic!("ContainmentGate deveria aceitar vetor válido '{case_id}': {e}")
        });
        let bundle = gate
            .export_photonic_h5_bundle(&act, &envelope, &governed)
            .expect("export_photonic_h5_bundle");
        let (ok, verdict) = invoke_photonic_h5_verifier(
            verifier_bin,
            &serde_json::to_string(&bundle).unwrap(),
            &["--trusted-pubkey-hex", &trusted_pubkey_hex],
        );
        assert!(
            ok && verdict["status"] == "PASS",
            "paridade positiva violada em '{case_id}': ContainmentGate aceitou, mas photonic-h5-verifier retornou {verdict}"
        );
    }

    // 2. Paridade negativa de perfis IETF: mesmos vetores inválidos contra ContainmentGate e photonic-h5-verifier.
    let invalid_profile_vectors = [
        (
            "ietf204-below-1260nm",
            PhotonicIetfProfile::Ietf204WavelengthRetune,
            OpticalActType::ActivateOpticalLink,
            1259u32,
        ),
        (
            "ietf204-above-1625nm",
            PhotonicIetfProfile::Ietf204WavelengthRetune,
            OpticalActType::ReconfigureOpticalRoute,
            1626u32,
        ),
        (
            "ietf204-deactivate-forbidden",
            PhotonicIetfProfile::Ietf204WavelengthRetune,
            OpticalActType::DeactivateOpticalLink,
            1550u32,
        ),
        (
            "ietf205-deactivate-forbidden",
            PhotonicIetfProfile::Ietf205OpticalTensorEgress,
            OpticalActType::DeactivateOpticalLink,
            1550u32,
        ),
        (
            "optical-lane-reconfigure-forbidden",
            PhotonicIetfProfile::OpticalLaneActivation,
            OpticalActType::ReconfigureOpticalRoute,
            1550u32,
        ),
        (
            "optical-lane-deactivate-forbidden",
            PhotonicIetfProfile::OpticalLaneActivation,
            OpticalActType::DeactivateOpticalLink,
            1550u32,
        ),
    ];

    for (case_id, profile, act_type, wavelength_nm) in invalid_profile_vectors {
        let envelope = fixture_envelope();
        let sink = Arc::new(AssertivePhotonicFinalitySink::new(
            envelope.current_policy_epoch,
            envelope.safety_plane_epoch,
            envelope.now_ns,
        ));
        let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
        let gate = build_gate(Arc::clone(&sink))
            .with_photonic_evidence_provider(provider as Arc<dyn PhotonicEvidenceProvider>)
            .with_photonic_evidence_signer(signer.clone());

        let mut act = fixture_act();
        act.act_id = format!("act-diff-invalid-{case_id}");
        act.nonce = format!("nonce-diff-invalid-{case_id}");
        act.ietf_profile = profile;
        act.act_type = act_type;
        act.wavelength_nm = wavelength_nm;

        let kernel_err = gate
            .authorize_photonic_act_with_evidence(&act, &envelope)
            .await
            .expect_err(&format!(
                "ContainmentGate deveria rejeitar perfil inválido '{case_id}'"
            ));
        assert_eq!(
            kernel_err.code,
            PhotonicRejectionCode::RejectedIetfProfileNotAllowed,
            "código inesperado no ContainmentGate para '{case_id}': {kernel_err}"
        );

        let gnmi = nominal_gnmi(&envelope);
        let bundle = build_signed_h5_bundle_for_differential_test(
            &act,
            &envelope,
            &gnmi,
            envelope.now_ns,
            envelope.now_ns,
            &signer,
        );
        let (ok, verdict) = invoke_photonic_h5_verifier(
            verifier_bin,
            &serde_json::to_string(&bundle).unwrap(),
            &["--trusted-pubkey-hex", &trusted_pubkey_hex],
        );
        assert!(
            !ok && verdict["status"] == "FAIL_CLOSED",
            "paridade diferencial violada em '{case_id}': ContainmentGate rejeitou com {:?}, mas photonic-h5-verifier retornou {verdict}",
            kernel_err.code
        );
        assert!(
            verdict["rejection_codes"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|c| c == "IETF_PROFILE_NOT_ALLOWED")),
            "código de rejeição divergente em '{case_id}': esperado IETF_PROFILE_NOT_ALLOWED, obtido {verdict}"
        );
    }

    // 3. Paridade negativa de timestamps entre ContainmentGate e photonic-h5-verifier.
    let envelope = fixture_envelope();
    let max_window_str = envelope.max_freshness_window_ns.to_string();
    let temporal_parity_vectors: [(&str, u64, u64, PhotonicRejectionCode, &str); 4] = [
        (
            "descriptor-freshness-future",
            envelope.now_ns + 1,
            envelope.now_ns - 25_000_000,
            PhotonicRejectionCode::RejectedExpiredDescriptor,
            "FRESHNESS_EXPIRED",
        ),
        (
            "descriptor-freshness-expired",
            envelope.now_ns - envelope.max_freshness_window_ns - 1,
            envelope.now_ns - 25_000_000,
            PhotonicRejectionCode::RejectedExpiredDescriptor,
            "FRESHNESS_EXPIRED",
        ),
        (
            "gnmi-sampled-stale-over-100ms",
            envelope.now_ns - 50_000_000,
            envelope.now_ns - GNMI_MAX_AGE_NS - 1,
            PhotonicRejectionCode::RejectedTelemetryMissing,
            "TIMESTAMP_INCOHERENT",
        ),
        (
            "gnmi-sampled-future",
            envelope.now_ns - 50_000_000,
            envelope.now_ns + 1,
            PhotonicRejectionCode::RejectedTelemetryMissing,
            "TIMESTAMP_INCOHERENT",
        ),
    ];

    for (case_id, freshness_ns, sampled_at_ns, expected_kernel_code, expected_verifier_code) in
        temporal_parity_vectors
    {
        let sink = Arc::new(AssertivePhotonicFinalitySink::new(
            envelope.current_policy_epoch,
            envelope.safety_plane_epoch,
            envelope.now_ns,
        ));
        let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
        let mut gnmi = nominal_gnmi(&envelope);
        gnmi.sampled_at_ns = sampled_at_ns;
        provider.set_gnmi_sample(gnmi.clone());

        let gate = build_gate(Arc::clone(&sink))
            .with_photonic_evidence_provider(provider as Arc<dyn PhotonicEvidenceProvider>)
            .with_photonic_evidence_signer(signer.clone());

        let mut act = fixture_act();
        act.act_id = format!("act-diff-time-{case_id}");
        act.nonce = format!("nonce-diff-time-{case_id}");
        act.freshness_ns = freshness_ns;

        let kernel_err = gate
            .authorize_photonic_act_with_evidence(&act, &envelope)
            .await
            .expect_err(&format!(
                "ContainmentGate deveria rejeitar vetor temporal '{case_id}'"
            ));
        assert_eq!(
            kernel_err.code, expected_kernel_code,
            "código inesperado no ContainmentGate para '{case_id}': {kernel_err}"
        );

        let bundle = build_signed_h5_bundle_for_differential_test(
            &act,
            &envelope,
            &gnmi,
            envelope.now_ns,
            envelope.now_ns,
            &signer,
        );
        let (ok, verdict) = invoke_photonic_h5_verifier(
            verifier_bin,
            &serde_json::to_string(&bundle).unwrap(),
            &[
                "--trusted-pubkey-hex",
                &trusted_pubkey_hex,
                "--max-freshness-window-ns",
                &max_window_str,
            ],
        );
        assert!(
            !ok && verdict["status"] == "FAIL_CLOSED",
            "paridade temporal violada em '{case_id}': ContainmentGate rejeitou com {:?}, mas photonic-h5-verifier retornou {verdict}",
            kernel_err.code
        );
        assert!(
            verdict["rejection_codes"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|c| c == expected_verifier_code)),
            "código de rejeição temporal divergente em '{case_id}': esperado {expected_verifier_code}, obtido {verdict}"
        );
    }

    // 4. Coerência temporal estrita de recibo e fingerprint (issued_at_ns / captured_at_ns)
    //    em bundles validamente assinados contra photonic-h5-verifier.
    let gnmi = nominal_gnmi(&envelope);
    let act = fixture_act();
    let receipt_tap_temporal_cases = [
        (
            "issued-before-freshness",
            act.freshness_ns - 1,
            envelope.now_ns,
        ),
        (
            "issued-before-sampled",
            gnmi.sampled_at_ns - 1,
            envelope.now_ns,
        ),
        ("issued-in-future", envelope.now_ns + 1, envelope.now_ns),
        (
            "captured-before-sampled",
            envelope.now_ns,
            gnmi.sampled_at_ns - 1,
        ),
        ("captured-in-future", envelope.now_ns, envelope.now_ns + 1),
    ];

    for (case_id, issued_at_ns, captured_at_ns) in receipt_tap_temporal_cases {
        let bundle = build_signed_h5_bundle_for_differential_test(
            &act,
            &envelope,
            &gnmi,
            issued_at_ns,
            captured_at_ns,
            &signer,
        );
        let (ok, verdict) = invoke_photonic_h5_verifier(
            verifier_bin,
            &serde_json::to_string(&bundle).unwrap(),
            &["--trusted-pubkey-hex", &trusted_pubkey_hex],
        );
        assert!(
            !ok && verdict["status"] == "FAIL_CLOSED",
            "coerência temporal '{case_id}' deveria falhar fechado no photonic-h5-verifier: {verdict}"
        );
        assert!(
            verdict["rejection_codes"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|c| c == "TIMESTAMP_INCOHERENT")),
            "esperado TIMESTAMP_INCOHERENT em '{case_id}', obtido {verdict}"
        );
    }
}

#[tokio::test]
async fn rejects_fail_closed_when_photonic_replay_capacity_is_saturated() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (mut gate, _provider) = build_governed_gate(Arc::clone(&sink), &envelope);
    gate = gate.with_photonic_replay_capacity(2);
    assert_eq!(gate.photonic_replay_capacity(), 2);
    assert_eq!(gate.photonic_capacity_limits().max_consumed_handles, 2);
    assert_eq!(gate.photonic_capacity_limits().max_consumed_nonces, 2);

    // 1. Dois atos distintos preenchem exatamente a capacidade configurada (C = 2).
    let mut act1 = fixture_act();
    act1.nonce = "nonce-bounded-cap-001".into();
    gate.authorize_photonic_act_with_evidence(&act1, &envelope)
        .await
        .expect("primeiro ato dentro da capacidade deve suceder");

    let mut act2 = fixture_act();
    act2.nonce = "nonce-bounded-cap-002".into();
    gate.authorize_photonic_act_with_evidence(&act2, &envelope)
        .await
        .expect("segundo ato dentro da capacidade deve suceder");
    assert_eq!(sink.commit_count(), 2);

    // 2. Terceiro ato na mesma policy_epoch deve falhar fechado (sem evicção silenciosa).
    let mut act3 = fixture_act();
    act3.nonce = "nonce-bounded-cap-003".into();
    let sat_err = gate
        .authorize_photonic_act_with_evidence(&act3, &envelope)
        .await
        .expect_err("saturação do cache anti-replay fotônico deve falhar fechado");
    assert_eq!(sat_err.code, PhotonicRejectionCode::RejectedReplay);
    assert_eq!(sink.commit_count(), 2);

    // 3. Replay do primeiro nonce continua bloqueado (garante que não houve evicção silenciosa).
    let replay_err = gate
        .authorize_photonic_act_with_evidence(&act1, &envelope)
        .await
        .expect_err("nonce anterior nunca pode ser evictado silenciosamente na mesma policy_epoch");
    assert_eq!(replay_err.code, PhotonicRejectionCode::RejectedReplay);
    assert_eq!(sink.commit_count(), 2);

    // 4. Rotação monotônica de policy_epoch (12 -> 13) limpa com segurança a janela anterior.
    let mut next_envelope = envelope.clone();
    next_envelope.current_policy_epoch = 13;
    let next_sink = Arc::new(AssertivePhotonicFinalitySink::new(
        next_envelope.current_policy_epoch,
        next_envelope.safety_plane_epoch,
        next_envelope.now_ns,
    ));
    let mut next_rules = fixture_policy_rules();
    next_rules.policy_epoch = 13;
    let signer = fixture_policy_signer();
    let trust = fixture_policy_trust_store(&signer);
    let next_bundle = build_signed_photonic_policy_bundle(
        &signer,
        &next_rules,
        3,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    gate =
        gate.with_photonic_finality_sink(Arc::clone(&next_sink) as Arc<dyn PhotonicFinalitySink>);
    gate.with_photonic_policy_bundle(&next_bundle, trust, 1, FIXTURE_NOW_SECS)
        .expect("rotação de policy_epoch válida deve ser acoplada");

    let mut rotated_act = fixture_act();
    rotated_act.policy_epoch = 13;
    rotated_act.nonce = "nonce-bounded-cap-epoch13-001".into();
    gate.authorize_photonic_act_with_evidence(&rotated_act, &next_envelope)
        .await
        .expect("ato após rotação monotônica de policy_epoch deve suceder");
    assert_eq!(next_sink.commit_count(), 1);
}

#[tokio::test]
async fn rejects_fail_closed_when_photonic_capacity_limits_are_saturated() {
    let envelope = fixture_envelope();

    // 1. Saturação do conjunto anti-replay de nonces (`consumed_photonic_nonces`).
    let sink_nonces = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (gate_nonces, _provider_nonces) = build_governed_gate(Arc::clone(&sink_nonces), &envelope);
    let gate_nonces =
        gate_nonces.with_photonic_capacity_limits(arkhe_kernel::PhotonicCapacityLimits {
            max_consumed_handles: 8,
            max_consumed_nonces: 2,
            max_evidence_records: 8,
            max_ring6_escalations: 8,
        });
    assert_eq!(
        gate_nonces.photonic_replay_capacity(),
        2,
        "photonic_replay_capacity() deve refletir min(max_consumed_handles, max_consumed_nonces)"
    );
    assert_eq!(
        gate_nonces.photonic_capacity_limits().max_consumed_handles,
        8
    );
    assert_eq!(
        gate_nonces.photonic_capacity_limits().max_consumed_nonces,
        2
    );

    // Verifica consultas indexadas O(log N) em `PhotonicPolicyBundleView`.
    let policy_view = gate_nonces
        .photonic_policy_bundle()
        .expect("policy bundle fotônico acoplado");
    assert!(policy_view.is_tenant_allowed("tenant-alpha"));
    assert!(!policy_view.is_tenant_allowed("tenant-unknown"));
    assert!(policy_view.is_data_class_allowed("confidential"));
    assert!(!policy_view.is_data_class_allowed("public-untrusted"));
    assert!(policy_view.is_device_revoked("pkg-revoked-01"));
    assert!(!policy_view.is_device_revoked("pkg-cpo-01"));

    for idx in 1..=2 {
        let mut act = fixture_act();
        act.act_id = format!("act-cap-nonce-{idx}");
        act.nonce = format!("nonce-cap-{idx}");
        gate_nonces
            .authorize_photonic_act_with_evidence(&act, &envelope)
            .await
            .expect("execuções dentro da capacidade anti-replay devem suceder");
    }
    assert_eq!(sink_nonces.issued_count(), 2);
    assert_eq!(sink_nonces.commit_count(), 2);

    // Replay de nonce já consumido continua retornando `RejectedReplay` mesmo no limite.
    let mut replay_act = fixture_act();
    replay_act.act_id = "act-cap-nonce-replay".into();
    replay_act.nonce = "nonce-cap-1".into();
    let replay_err = gate_nonces
        .authorize_photonic_act_with_evidence(&replay_act, &envelope)
        .await
        .expect_err("replay de nonce já consumido deve continuar rejeitado com RejectedReplay");
    assert_eq!(replay_err.code, PhotonicRejectionCode::RejectedReplay);

    // 3º nonce inédito excede a capacidade e falha fechado sem acionar o sink.
    let mut overflow_nonce_act = fixture_act();
    overflow_nonce_act.act_id = "act-cap-nonce-3".into();
    overflow_nonce_act.nonce = "nonce-cap-3".into();
    let nonce_cap_err = gate_nonces
        .authorize_photonic_act_with_evidence(&overflow_nonce_act, &envelope)
        .await
        .expect_err("saturação de consumed_photonic_nonces deve falhar fechado");
    assert_eq!(nonce_cap_err.code, PhotonicRejectionCode::RejectedReplay);
    assert_eq!(
        sink_nonces.issued_count(),
        2,
        "sink não pode emitir handle quando consumed_photonic_nonces está saturado"
    );
    assert_eq!(sink_nonces.commit_count(), 2);

    // 2. Saturação do conjunto anti-replay de handles (`consumed_photonic_handles`).
    let sink_handles = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (gate_handles, _provider_handles) =
        build_governed_gate(Arc::clone(&sink_handles), &envelope);
    let gate_handles =
        gate_handles.with_photonic_capacity_limits(arkhe_kernel::PhotonicCapacityLimits {
            max_consumed_handles: 1,
            max_consumed_nonces: 4,
            max_evidence_records: 8,
            max_ring6_escalations: 8,
        });
    assert_eq!(
        gate_handles.photonic_replay_capacity(),
        1,
        "photonic_replay_capacity() deve refletir min(max_consumed_handles, max_consumed_nonces)"
    );

    let mut h1 = fixture_act();
    h1.act_id = "act-cap-handle-1".into();
    h1.nonce = "nonce-handle-cap-1".into();
    gate_handles
        .authorize_photonic_act_with_evidence(&h1, &envelope)
        .await
        .expect("primeira execução dentro do limite de handles deve suceder");
    assert_eq!(sink_handles.commit_count(), 1);

    let mut h2 = fixture_act();
    h2.act_id = "act-cap-handle-2".into();
    h2.nonce = "nonce-handle-cap-2".into();
    let handle_cap_err = gate_handles
        .authorize_photonic_act_with_evidence(&h2, &envelope)
        .await
        .expect_err("saturação de consumed_photonic_handles deve falhar fechado antes do commit");
    assert_eq!(handle_cap_err.code, PhotonicRejectionCode::RejectedReplay);
    assert_eq!(
        sink_handles.commit_count(),
        1,
        "commit_execution não pode ocorrer quando consumed_photonic_handles está saturado"
    );

    // 3. Saturação do histórico de evidência V1/H5 (`photonic_evidence_records`).
    let sink_evidence = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (gate_evidence, _provider_evidence) =
        build_governed_gate(Arc::clone(&sink_evidence), &envelope);
    let gate_evidence =
        gate_evidence.with_photonic_capacity_limits(arkhe_kernel::PhotonicCapacityLimits {
            max_consumed_handles: 8,
            max_consumed_nonces: 8,
            max_evidence_records: 1,
            max_ring6_escalations: 8,
        });

    let mut ev1 = fixture_act();
    ev1.act_id = "act-cap-evidence-1".into();
    ev1.nonce = "nonce-evidence-cap-1".into();
    gate_evidence
        .authorize_photonic_act_with_evidence(&ev1, &envelope)
        .await
        .expect("primeira evidência dentro da capacidade deve suceder");
    assert_eq!(gate_evidence.photonic_evidence_records().len(), 1);
    assert_eq!(sink_evidence.commit_count(), 1);

    let mut ev2 = fixture_act();
    ev2.act_id = "act-cap-evidence-2".into();
    ev2.nonce = "nonce-evidence-cap-2".into();
    let evidence_cap_err = gate_evidence
        .authorize_photonic_act_with_evidence(&ev2, &envelope)
        .await
        .expect_err("saturação de photonic_evidence_records deve falhar fechado antes da atuação");
    assert_eq!(
        evidence_cap_err.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );
    assert_eq!(gate_evidence.photonic_evidence_records().len(), 1);
    assert_eq!(
        sink_evidence.commit_count(),
        1,
        "sink não pode efetuar commit quando photonic_evidence_records está saturado"
    );

    // 4. Saturação da fila de escalonamentos Ring 6 (`ring6_photonic_escalations`).
    let sink_ring6 = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (gate_ring6, provider_ring6) = build_governed_gate(Arc::clone(&sink_ring6), &envelope);
    let gate_ring6 =
        gate_ring6.with_photonic_capacity_limits(arkhe_kernel::PhotonicCapacityLimits {
            max_consumed_handles: 8,
            max_consumed_nonces: 8,
            max_evidence_records: 8,
            max_ring6_escalations: 1,
        });
    provider_ring6.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-cap-ring6".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - 10_000_000,
        pre_fec_ber_e12: 20,
        baseline_ber_e12: 20,
        observation_window_secs: 60,
        tfln_bias_drift_mv: (envelope.max_tfln_bias_drift_mv as i32) + 10,
        measured_power_mw: 240,
        measured_temp_c: 68,
        hardware_fingerprint: envelope.expected_fingerprint,
    });

    let mut r1 = fixture_act();
    r1.act_id = "act-cap-ring6-1".into();
    r1.nonce = "nonce-ring6-cap-1".into();
    let first_drift_err = gate_ring6
        .authorize_photonic_act_with_evidence(&r1, &envelope)
        .await
        .expect_err("primeiro desvio TFLN deve escalar para Ring 6");
    assert_eq!(
        first_drift_err.code,
        PhotonicRejectionCode::RejectedBiasDrift
    );
    assert_eq!(gate_ring6.ring6_photonic_escalations().len(), 1);
    assert_eq!(gate_ring6.photonic_evidence_records().len(), 1);

    let mut r2 = fixture_act();
    r2.act_id = "act-cap-ring6-2".into();
    r2.nonce = "nonce-ring6-cap-2".into();
    let ring6_cap_err = gate_ring6
        .authorize_photonic_act_with_evidence(&r2, &envelope)
        .await
        .expect_err("saturação de ring6_photonic_escalations deve falhar fechado");
    assert_eq!(
        ring6_cap_err.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );
    assert_eq!(gate_ring6.ring6_photonic_escalations().len(), 1);
    assert_eq!(
        gate_ring6.photonic_evidence_records().len(),
        1,
        "evidência órfã não deve ser anexada quando ring6_photonic_escalations está saturado"
    );
    assert_eq!(sink_ring6.commit_count(), 0);
}

#[tokio::test]
async fn photonic_gate_rejects_revoked_device_and_disallowed_tenant_or_data_class() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (gate, _provider) = build_governed_gate(Arc::clone(&sink), &envelope);

    // 1. Dispositivo revogado em revoked_device_ids (BTreeSet O(log N)) falha com RejectedStalePolicy.
    let mut revoked_pkg_act = fixture_act();
    revoked_pkg_act.package_id = "pkg-revoked-01".into();
    let revoked_err = gate
        .authorize_photonic_act_with_evidence(&revoked_pkg_act, &envelope)
        .await
        .expect_err("package_id revogado deve falhar fechado");
    assert_eq!(revoked_err.code, PhotonicRejectionCode::RejectedStalePolicy);

    // 2. Tenant fora de allowed_tenants (BTreeSet O(log N)) falha com RejectedEgressOutOfScope.
    let mut bad_tenant_act = fixture_act();
    bad_tenant_act.tenant = "tenant-untrusted".into();
    let tenant_err = gate
        .authorize_photonic_act_with_evidence(&bad_tenant_act, &envelope)
        .await
        .expect_err("tenant não autorizado deve falhar fechado");
    assert_eq!(
        tenant_err.code,
        PhotonicRejectionCode::RejectedEgressOutOfScope
    );

    // 3. data_class fora de allowed_data_classes (BTreeSet O(log N)) falha com RejectedDataClassNotAllowed.
    let mut bad_data_class_act = fixture_act();
    bad_data_class_act.data_class = "public-unclassified".into();
    let data_class_err = gate
        .authorize_photonic_act_with_evidence(&bad_data_class_act, &envelope)
        .await
        .expect_err("data_class fora da allowlist deve falhar fechado");
    assert_eq!(
        data_class_err.code,
        PhotonicRejectionCode::RejectedDataClassNotAllowed
    );

    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn rolls_back_photonic_nonce_reservation_after_safety_plane_pre_dispatch_veto() {
    use std::sync::atomic::AtomicBool;
    use tokio::sync::Notify;

    /// Cliente `SafetyPlaneClient` com status nominal que permite vetar `pre_dispatch`
    /// sob demanda e sincronizar reservas intercaladas para validar rollback `O(1)` em
    /// `BoundedReplaySet::remove()`.
    struct VetoablePreDispatchSafetyClient {
        inner: NominalPhotonicSafetyPlaneClient,
        veto_pre_dispatch: AtomicBool,
        veto_target_nonce_pause: AtomicBool,
        entered_pre_dispatch: Notify,
        release_veto: Notify,
        pre_dispatch_calls: AtomicU64,
    }

    impl VetoablePreDispatchSafetyClient {
        fn new() -> Self {
            Self {
                inner: NominalPhotonicSafetyPlaneClient::nominal(),
                veto_pre_dispatch: AtomicBool::new(false),
                veto_target_nonce_pause: AtomicBool::new(false),
                entered_pre_dispatch: Notify::new(),
                release_veto: Notify::new(),
                pre_dispatch_calls: AtomicU64::new(0),
            }
        }
    }

    #[async_trait]
    impl CapabilityChecker for VetoablePreDispatchSafetyClient {
        async fn check_capability(
            &self,
            principal: &str,
            action: &str,
            scope: &str,
            now: u64,
        ) -> GateDecision {
            self.inner
                .check_capability(principal, action, scope, now)
                .await
        }
    }

    #[async_trait]
    impl SafetyPlaneClient for VetoablePreDispatchSafetyClient {
        async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
            self.inner.fetch_status().await
        }

        async fn check_pre_dispatch_clamp(
            &self,
            cmd: &PreDispatchActuatorCommand,
        ) -> Result<PreDispatchClampResult, SafetyClientError> {
            self.inner.check_pre_dispatch_clamp(cmd).await
        }

        fn verify_signed_receipt(
            &self,
            receipt: &SignedSafetyReceipt,
        ) -> Result<(), SafetyClientError> {
            self.inner.verify_signed_receipt(receipt)
        }

        async fn pre_dispatch(
            &self,
            intent_digest: &str,
            action: &str,
            principal: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            self.pre_dispatch_calls.fetch_add(1, Ordering::SeqCst);
            if self.veto_target_nonce_pause.swap(false, Ordering::SeqCst) {
                self.entered_pre_dispatch.notify_one();
                self.release_veto.notified().await;
                return Err(SafetyClientError::Rejected(
                    "veto intercalado em SafetyPlane::pre_dispatch".into(),
                ));
            }
            if self.veto_pre_dispatch.load(Ordering::SeqCst) {
                return Err(SafetyClientError::Rejected(
                    "veto determinístico em SafetyPlane::pre_dispatch".into(),
                ));
            }
            self.inner
                .pre_dispatch(intent_digest, action, principal)
                .await
        }

        async fn record_post_execution(
            &self,
            intent_digest: &str,
            authorization_ref: &str,
            outcome: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            self.inner
                .record_post_execution(intent_digest, authorization_ref, outcome)
                .await
        }

        fn pre_dispatch_blocking(
            &self,
            intent_digest: &str,
            action: &str,
            principal: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            self.inner
                .pre_dispatch_blocking(intent_digest, action, principal)
        }

        fn record_post_execution_blocking(
            &self,
            intent_digest: &str,
            authorization_ref: &str,
            outcome: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            self.inner
                .record_post_execution_blocking(intent_digest, authorization_ref, outcome)
        }
    }

    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let safety_client = Arc::new(VetoablePreDispatchSafetyClient::new());
    let (gate, _provider) = build_governed_gate(Arc::clone(&sink), &envelope);
    let gate = Arc::new(
        gate.with_safety_plane_client(Arc::clone(&safety_client) as Arc<dyn SafetyPlaneClient>)
            .with_photonic_capacity_limits(arkhe_kernel::PhotonicCapacityLimits {
                max_consumed_handles: 4,
                max_consumed_nonces: 2,
                max_evidence_records: 8,
                max_ring6_escalations: 8,
            }),
    );
    assert_eq!(gate.photonic_replay_capacity(), 2);

    // 1. Veto síncrono em `SafetyPlane::pre_dispatch` deve desfazer a reserva do nonce
    //    sem consumir capacidade nem bloquear reutilização posterior do mesmo nonce.
    safety_client
        .veto_pre_dispatch
        .store(true, Ordering::SeqCst);
    let mut act_vetoed = fixture_act();
    act_vetoed.act_id = "act-pre-dispatch-veto-1".into();
    act_vetoed.nonce = "nonce-pre-dispatch-veto-1".into();
    let veto_err = gate
        .authorize_photonic_act_with_evidence(&act_vetoed, &envelope)
        .await
        .expect_err("veto em SafetyPlane::pre_dispatch deve falhar fechado");
    assert_eq!(veto_err.code, PhotonicRejectionCode::RejectedInvalidReceipt);
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.commit_count(), 0);

    // 2. Rollback intercalado: tarefa A reserva `act_vetoed` e pausa em `pre_dispatch`;
    //    tarefa B reserva e confirma `act_other` (ocupando 2/2 slots temporariamente);
    //    tarefa A então sofre veto e remove `act_vetoed` (não-cauda), liberando o slot.
    safety_client
        .veto_pre_dispatch
        .store(false, Ordering::SeqCst);
    safety_client
        .veto_target_nonce_pause
        .store(true, Ordering::SeqCst);

    let gate_a = Arc::clone(&gate);
    let env_a = envelope.clone();
    let act_a = act_vetoed.clone();
    let task_a = tokio::spawn(async move {
        gate_a
            .authorize_photonic_act_with_evidence(&act_a, &env_a)
            .await
    });

    safety_client.entered_pre_dispatch.notified().await;

    let mut act_other = fixture_act();
    act_other.act_id = "act-pre-dispatch-committed-1".into();
    act_other.nonce = "nonce-pre-dispatch-committed-1".into();
    gate.authorize_photonic_act_with_evidence(&act_other, &envelope)
        .await
        .expect("ato concorrente dentro da capacidade restante (2/2) deve suceder");
    assert_eq!(sink.commit_count(), 1);

    safety_client.release_veto.notify_one();
    let interleaved_err = task_a
        .await
        .expect("join tarefa A")
        .expect_err("tarefa A vetada em SafetyPlane::pre_dispatch deve falhar fechado");
    assert_eq!(
        interleaved_err.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );
    assert_eq!(sink.commit_count(), 1);

    // 3. Reenvio do mesmo nonce após o rollback deve suceder (preenchendo 2/2).
    gate.authorize_photonic_act_with_evidence(&act_vetoed, &envelope)
        .await
        .expect("nonce devolvido pelo rollback O(1) deve poder ser reutilizado com sucesso");
    assert_eq!(sink.commit_count(), 2);

    // 4. Terceiro nonce inédito excede max_consumed_nonces = 2 e falha fechado.
    let mut act_overflow = fixture_act();
    act_overflow.act_id = "act-pre-dispatch-overflow".into();
    act_overflow.nonce = "nonce-pre-dispatch-overflow".into();
    let overflow_err = gate
        .authorize_photonic_act_with_evidence(&act_overflow, &envelope)
        .await
        .expect_err("capacidade saturada (2/2) deve continuar fail-closed");
    assert_eq!(overflow_err.code, PhotonicRejectionCode::RejectedReplay);
    assert_eq!(sink.commit_count(), 2);
}

/// Cliente `SafetyPlaneClient` nominal que cede o executor (`yield_now`) em `fetch_status`,
/// expondo janelas TOCTOU entre pré-checagens soltas e `sink.commit_execution` sob `tokio::join!`.
struct YieldingNominalPhotonicSafetyPlaneClient {
    inner: NominalPhotonicSafetyPlaneClient,
}

impl YieldingNominalPhotonicSafetyPlaneClient {
    fn new() -> Self {
        Self {
            inner: NominalPhotonicSafetyPlaneClient::nominal(),
        }
    }
}

#[async_trait]
impl CapabilityChecker for YieldingNominalPhotonicSafetyPlaneClient {
    async fn check_capability(
        &self,
        principal: &str,
        action: &str,
        scope: &str,
        now: u64,
    ) -> GateDecision {
        self.inner
            .check_capability(principal, action, scope, now)
            .await
    }
}

#[async_trait]
impl SafetyPlaneClient for YieldingNominalPhotonicSafetyPlaneClient {
    async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        tokio::task::yield_now().await;
        self.inner.fetch_status().await
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &PreDispatchActuatorCommand,
    ) -> Result<PreDispatchClampResult, SafetyClientError> {
        self.inner.check_pre_dispatch_clamp(cmd).await
    }

    fn verify_signed_receipt(
        &self,
        receipt: &SignedSafetyReceipt,
    ) -> Result<(), SafetyClientError> {
        self.inner.verify_signed_receipt(receipt)
    }

    async fn pre_dispatch(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        tokio::task::yield_now().await;
        self.inner
            .pre_dispatch(intent_digest, action, principal)
            .await
    }

    async fn record_post_execution(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        self.inner
            .record_post_execution(intent_digest, authorization_ref, outcome)
            .await
    }

    fn pre_dispatch_blocking(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        self.inner
            .pre_dispatch_blocking(intent_digest, action, principal)
    }

    fn record_post_execution_blocking(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        self.inner
            .record_post_execution_blocking(intent_digest, authorization_ref, outcome)
    }
}

#[tokio::test]
async fn test_concurrent_evidence_capacity_allows_exact_slot_count_without_unrecorded_commit() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let (gate, _provider) = build_governed_gate(Arc::clone(&sink), &envelope);
    let gate = gate
        .with_safety_plane_client(Arc::new(YieldingNominalPhotonicSafetyPlaneClient::new()))
        .with_photonic_capacity_limits(arkhe_kernel::PhotonicCapacityLimits {
            max_consumed_handles: 8,
            max_consumed_nonces: 8,
            max_evidence_records: 1,
            max_ring6_escalations: 8,
        });

    let mut act1 = fixture_act();
    act1.act_id = "act-concurrent-ev-1".into();
    act1.nonce = "nonce-concurrent-ev-1".into();

    let mut act2 = fixture_act();
    act2.act_id = "act-concurrent-ev-2".into();
    act2.nonce = "nonce-concurrent-ev-2".into();

    let (res1, res2) = tokio::join!(
        gate.authorize_photonic_act_with_evidence(&act1, &envelope),
        gate.authorize_photonic_act_with_evidence(&act2, &envelope),
    );

    let ok_count = usize::from(res1.is_ok()) + usize::from(res2.is_ok());
    let rejected_err = match (res1, res2) {
        (Ok(_), Err(err)) | (Err(err), Ok(_)) => err,
        other => panic!("esperado exatamente 1 sucesso e 1 rejeição fail-closed; obtido {other:?}"),
    };

    assert_eq!(ok_count, 1);
    assert_eq!(
        rejected_err.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );
    assert_eq!(
        sink.commit_count(),
        1,
        "nenhum commit no sink pode ocorrer sem slot reservado de evidência V1/H5"
    );
    assert_eq!(
        gate.photonic_evidence_records().len(),
        1,
        "histórico de evidência V1/H5 deve conter exatamente 1 registro"
    );
}

struct BarrierPhotonicEvidenceProvider {
    sample: GnmiTelemetrySample,
    barrier: Arc<std::sync::Barrier>,
}

impl PhotonicEvidenceProvider for BarrierPhotonicEvidenceProvider {
    fn latest_gnmi_sample(
        &self,
        _act: &OpticalCandidateAct,
        _envelope: &PhotonicPolicyEnvelope,
    ) -> Result<Option<GnmiTelemetrySample>, PhotonicFinalityError> {
        self.barrier.wait();
        Ok(Some(self.sample.clone()))
    }

    fn capture_io_fingerprint(
        &self,
        _act: &OpticalCandidateAct,
        _envelope: &PhotonicPolicyEnvelope,
        _receipt: &FinalityReceipt,
    ) -> Result<Option<OpticalIoFingerprint>, PhotonicFinalityError> {
        Ok(None)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_concurrent_ring6_capacity_prevents_orphan_v1_h5_evidence() {
    let envelope = fixture_envelope();

    // Sincroniza 2 threads exatamente em `latest_gnmi_sample` (antes da checagem/reserva Ring 6)
    // disparando o tripwire PHOT-I12 para expor a janela TOCTOU entre checagem Ring 6 e append V1/H5.
    for round in 0..32u64 {
        let sink = Arc::new(AssertivePhotonicFinalitySink::new(
            envelope.current_policy_epoch,
            envelope.safety_plane_epoch,
            envelope.now_ns,
        ));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let provider = Arc::new(BarrierPhotonicEvidenceProvider {
            sample: GnmiTelemetrySample {
                stream_id: format!("gnmi-concurrent-ring6-{round}"),
                cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
                sampled_at_ns: envelope.now_ns - 10_000_000,
                pre_fec_ber_e12: 2_000,
                baseline_ber_e12: 100,
                observation_window_secs: 3600,
                tfln_bias_drift_mv: 2,
                measured_power_mw: 240,
                measured_temp_c: 68,
                hardware_fingerprint: envelope.expected_fingerprint,
            },
            barrier,
        });
        let gate = Arc::new(
            build_gate(Arc::clone(&sink))
                .with_photonic_evidence_provider(provider as Arc<dyn PhotonicEvidenceProvider>)
                .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]))
                .with_photonic_capacity_limits(arkhe_kernel::PhotonicCapacityLimits {
                    max_consumed_handles: 8,
                    max_consumed_nonces: 8,
                    max_evidence_records: 8,
                    max_ring6_escalations: 1,
                }),
        );

        let mut act1 = fixture_act();
        act1.act_id = format!("act-concurrent-ring6-{round}-1");
        act1.nonce = format!("nonce-concurrent-ring6-{round}-1");

        let mut act2 = fixture_act();
        act2.act_id = format!("act-concurrent-ring6-{round}-2");
        act2.nonce = format!("nonce-concurrent-ring6-{round}-2");

        let g1 = Arc::clone(&gate);
        let e1 = envelope.clone();
        let h1 =
            tokio::spawn(async move { g1.authorize_photonic_act_with_evidence(&act1, &e1).await });

        let g2 = Arc::clone(&gate);
        let e2 = envelope.clone();
        let h2 =
            tokio::spawn(async move { g2.authorize_photonic_act_with_evidence(&act2, &e2).await });

        let (r1, r2) = tokio::join!(h1, h2);
        let err1 = r1
            .expect("task 1 não deve entrar em pânico")
            .expect_err("escalonamento Ring 6 deve retornar erro");
        let err2 = r2
            .expect("task 2 não deve entrar em pânico")
            .expect_err("escalonamento Ring 6 deve retornar erro");

        let codes = [err1.code, err2.code];
        assert!(
            codes.contains(&PhotonicRejectionCode::RejectedLinkDegradation),
            "exatamente um escalonamento deve ser registrado como RejectedLinkDegradation (rodada {round}): {codes:?}"
        );
        assert!(
            codes.contains(&PhotonicRejectionCode::RejectedInvalidReceipt),
            "escalonamento excedente deve falhar fechado com RejectedInvalidReceipt (rodada {round}): {codes:?}"
        );
        assert_eq!(
            gate.ring6_photonic_escalations().len(),
            1,
            "fila Ring 6 deve conter exatamente 1 escalonamento (rodada {round})"
        );
        assert_eq!(
            gate.photonic_evidence_records().len(),
            1,
            "evidência V1/H5 órfã não pode ser gravada quando Ring 6 está saturado (rodada {round})"
        );
        assert_eq!(sink.commit_count(), 0);
    }
}
