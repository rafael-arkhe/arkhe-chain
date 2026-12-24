//! Testes de integração fail-closed da Arquitetura de Governança Fotônica
//! (AGF / IETF Execution Finality) acoplada ao `ContainmentGate` (`ActionGate`),
//! `SafetyPlane` e `Ring 6`, bem como o teste consumidor ponta a ponta do verificador
//! externo independente `scripts/verify_photonic_receipt_v1_h5.py`.
//!
//! Todos os testes do gate utilizam [`AssertivePhotonicFinalitySink`], um mock assertivo
//! que valida ativamente o contrato (descritor completo, `policy_epoch`,
//! `safety_plane_epoch`, `route_commitment` e unicidade `SINGLE_USE` do handle)
//! antes de devolver qualquer recibo ao gate.

use arkhe_core::photonic::{
    ExecutionHandle, FinalityReceipt, GnmiOpticalEvidence, HandleSemantics,
    IoFingerprintReconciliation, OpticalActType, OpticalCandidateAct, OpticalCandidateDescriptor,
    OpticalTelemetry, PhotonicFinalityError, PhotonicFinalityReceipt, PhotonicFinalitySink,
    PhotonicH5BundleV1, PhotonicPolicyEnvelope, PhotonicProfile, PhotonicRejectionCode,
    RevocationState, Ring6ChainLink, EXECUTION_HANDLE_SINGLE_USE, PHOTONIC_H5_BUNDLE_SCHEMA,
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
use serde_json::Value;
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::process::Command;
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

// ---------------------------------------------------------------------------
// Teste consumidor ponta a ponta do verificador externo independente H5/Ed25519
// ---------------------------------------------------------------------------

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("kernel/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn build_signed_photonic_h5_bundle(
    profile: PhotonicProfile,
    seed: [u8; 32],
    wavelength_nm: u64,
    policy_epoch: u64,
    nonce: &str,
) -> PhotonicH5BundleV1 {
    let signing_key = SigningKey::from_bytes(&seed);
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let issued_at_unix = 1_766_500_120u64;

    let mut descriptor = OpticalCandidateDescriptor {
        act_id: format!("act-photonic-{}-001", profile.as_str()),
        channel_id: "ch-cband-042".to_string(),
        wavelength_nm,
        modulation_format: match profile {
            PhotonicProfile::Ietf204 => "dp_16qam".to_string(),
            PhotonicProfile::Ietf205 => "dp_qpsk".to_string(),
            PhotonicProfile::OpticalLane => "pam4".to_string(),
        },
        tx_power_mdbm: 250,
        policy_epoch,
        nonce: nonce.to_string(),
        candidate_act_digest_blake3: String::new(),
    };
    descriptor.candidate_act_digest_blake3 = descriptor.compute_digest_blake3();

    let mut gnmi_evidence = GnmiOpticalEvidence {
        target_node: "roadm-sp-01.arkhe.net".to_string(),
        path: "/openconfig-optical-amplifier:optical-amplifier/state/actual-gain".to_string(),
        observed_wavelength_nm: wavelength_nm,
        osnr_mdbm: 24_500,
        bias_drift_pm: 12,
        observed_at_unix: issued_at_unix - 1,
        telemetry_digest_blake3: String::new(),
    };
    gnmi_evidence.telemetry_digest_blake3 = gnmi_evidence.compute_telemetry_digest_blake3();

    let reconciled_digest = IoFingerprintReconciliation::compute_reconciled_digest_blake3(
        profile,
        policy_epoch,
        nonce,
        &descriptor.candidate_act_digest_blake3,
        &gnmi_evidence.telemetry_digest_blake3,
    );
    let io_fingerprint = IoFingerprintReconciliation {
        input_digest_blake3: descriptor.candidate_act_digest_blake3.clone(),
        output_digest_blake3: gnmi_evidence.telemetry_digest_blake3.clone(),
        reconciled_digest_blake3: reconciled_digest.clone(),
        reconciliation_status: "matched".to_string(),
    };

    let mut link0 = Ring6ChainLink {
        seq: 0,
        stage: "R5_POLICY_ADMIT".to_string(),
        prev_hash_blake3: Ring6ChainLink::genesis_prev_hash_blake3(),
        policy_epoch,
        safety_plane_epoch: 9,
        bias_drift_pm: 8,
        payload_digest_blake3: descriptor.candidate_act_digest_blake3.clone(),
        verdict: "admitted".to_string(),
        link_hash_blake3: String::new(),
    };
    link0.link_hash_blake3 = link0.compute_link_hash_blake3();

    let mut link1 = Ring6ChainLink {
        seq: 1,
        stage: "R8_H5_RECONCILE".to_string(),
        prev_hash_blake3: link0.link_hash_blake3.clone(),
        policy_epoch,
        safety_plane_epoch: 9,
        bias_drift_pm: gnmi_evidence.bias_drift_pm,
        payload_digest_blake3: reconciled_digest,
        verdict: "admitted".to_string(),
        link_hash_blake3: String::new(),
    };
    link1.link_hash_blake3 = link1.compute_link_hash_blake3();

    let mut finality_receipt = PhotonicFinalityReceipt {
        receipt_id: String::new(),
        candidate_act_digest_blake3: descriptor.candidate_act_digest_blake3.clone(),
        nonce: nonce.to_string(),
        policy_epoch,
        fs_state: "consumed".to_string(),
        decision: "allow".to_string(),
        issued_at_unix,
        receipt_digest_sha256: String::new(),
        signature_hex: String::new(),
    };
    let receipt_digest = finality_receipt.compute_receipt_digest_sha256(profile);
    finality_receipt.receipt_id = receipt_digest.clone();
    finality_receipt.receipt_digest_sha256 = receipt_digest;

    let mut bundle = PhotonicH5BundleV1 {
        schema: PHOTONIC_H5_BUNDLE_SCHEMA.to_string(),
        profile,
        descriptor,
        finality_receipt,
        gnmi_evidence,
        io_fingerprint,
        ring6_chain: vec![link0, link1],
        h5_root: String::new(),
        public_key_hex,
    };
    bundle.h5_root = bundle
        .compute_h5_root_sha256()
        .expect("ring6_chain não-vazia gera h5_root");

    // Verificação cruzada do SHA-256 interno de arkhe-core contra crate `sha2`.
    let sig_payload = bundle.signing_payload_bytes();
    let expected_sha256 = hex::encode(Sha256::digest(&sig_payload));
    let core_sha256 = hex::encode(arkhe_core::photonic::sha256_bytes(&sig_payload));
    assert_eq!(core_sha256, expected_sha256);

    let signature = signing_key.sign(&sig_payload);
    bundle.finality_receipt.signature_hex = hex::encode(signature.to_bytes());
    bundle
}

fn invoke_external_verifier(raw_json: &str, pinned_pubkey: Option<&str>) -> (i32, Value) {
    let script = repo_root().join("scripts/verify_photonic_receipt_v1_h5.py");
    assert!(
        script.is_file(),
        "verificador externo obrigatório ausente em {}",
        script.display()
    );

    let tmp_path = std::env::temp_dir().join(format!(
        "photonic_h5_bundle_{}_{}.json",
        std::process::id(),
        blake3::hash(raw_json.as_bytes()).to_hex()
    ));
    std::fs::write(&tmp_path, raw_json).expect("escrever bundle temporário");

    let mut cmd = Command::new("python3");
    cmd.arg(&script).arg(&tmp_path);
    if let Some(pk) = pinned_pubkey {
        cmd.arg("--public-key-hex").arg(pk);
    }

    let output = cmd
        .output()
        .expect("executar python3 scripts/verify_photonic_receipt_v1_h5.py");
    let _ = std::fs::remove_file(&tmp_path);

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "saída JSON inválida do verificador externo (exit={code}): {err}\nstdout={stdout}\nstderr={stderr}"
        )
    });
    (code, parsed)
}

#[test]
fn test_external_h5_verifier_rederives_authorization_and_rejects_tampering() {
    // 1. Casos válidos para os três perfis canônicos (IETF 204, IETF 205 e OpticalLane).
    let profiles = [
        (
            PhotonicProfile::Ietf204,
            [0x11u8; 32],
            1550,
            7,
            "11111111111111111111111111111111",
        ),
        (
            PhotonicProfile::Ietf205,
            [0x22u8; 32],
            1532,
            12,
            "22222222222222222222222222222222",
        ),
        (
            PhotonicProfile::OpticalLane,
            [0x33u8; 32],
            1310,
            19,
            "33333333333333333333333333333333",
        ),
    ];

    for (profile, seed, wavelength_nm, policy_epoch, nonce) in profiles {
        let bundle =
            build_signed_photonic_h5_bundle(profile, seed, wavelength_nm, policy_epoch, nonce);
        let raw = serde_json::to_string(&bundle).expect("serializar bundle válido");
        let (code, verdict) = invoke_external_verifier(&raw, Some(&bundle.public_key_hex));
        assert_eq!(
            code, 0,
            "perfil {:?} deveria passar no verificador externo: {verdict}",
            profile
        );
        assert_eq!(verdict["status"], "PASS", "verdict={verdict}");
        assert_eq!(verdict["h5_root"], bundle.h5_root);
        assert_eq!(verdict["errors"], serde_json::json!([]));
    }

    // Bundle base para mutações adversariais fail-closed.
    let base = build_signed_photonic_h5_bundle(
        PhotonicProfile::Ietf204,
        [0x44u8; 32],
        1550,
        21,
        "44444444444444444444444444444444",
    );

    // 2. Adulteração de wavelength_nm.
    let mut tampered_wavelength = base.clone();
    tampered_wavelength.descriptor.wavelength_nm = 1551;
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_wavelength).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "wavelength_nm adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 3. Adulteração de policy_epoch.
    let mut tampered_epoch = base.clone();
    tampered_epoch.descriptor.policy_epoch = 22;
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_epoch).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "policy_epoch adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 4. Adulteração de nonce.
    let mut tampered_nonce = base.clone();
    tampered_nonce.descriptor.nonce = "55555555555555555555555555555555".to_string();
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_nonce).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "nonce adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 5. Adulteração de io_fingerprint.
    let mut tampered_io = base.clone();
    tampered_io.io_fingerprint.reconciled_digest_blake3 = "a".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_io).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "io_fingerprint adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 6. Adulteração de assinatura Ed25519 (flip de bit no último byte).
    let mut tampered_sig = base.clone();
    let mut sig_bytes = hex::decode(&tampered_sig.finality_receipt.signature_hex).unwrap();
    sig_bytes[63] ^= 0x01;
    tampered_sig.finality_receipt.signature_hex = hex::encode(sig_bytes);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_sig).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "assinatura Ed25519 adulterada deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 7. Rejeição de digest zero (00..00).
    let mut zero_digest = base.clone();
    zero_digest.h5_root = "0".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&zero_digest).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "digest zero deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 8. Adulteração do encadeamento Ring 6.
    let mut tampered_ring6 = base.clone();
    tampered_ring6.ring6_chain[1].prev_hash_blake3 = "b".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_ring6).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "quebra de cadeia Ring 6 deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 9. Rejeição de campo desconhecido e chave JSON duplicada.
    let valid_raw = serde_json::to_string(&base).unwrap();
    let with_unknown = format!("{{\"unknown_field\":1,{}", &valid_raw[1..]);
    let (code, verdict) = invoke_external_verifier(&with_unknown, Some(&base.public_key_hex));
    assert_ne!(code, 0, "campo desconhecido deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    let with_duplicate = format!("{{\"h5_root\":\"{}\",{}", "c".repeat(64), &valid_raw[1..]);
    let (code, verdict) = invoke_external_verifier(&with_duplicate, Some(&base.public_key_hex));
    assert_ne!(code, 0, "chave JSON duplicada deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");
}
