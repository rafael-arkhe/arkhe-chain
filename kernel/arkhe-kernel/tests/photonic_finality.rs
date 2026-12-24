//! Testes de integração fail-closed da Arquitetura de Governança Fotônica
//! (AGF / IETF Execution Finality) acoplada ao `ContainmentGate` (`ActionGate`),
//! `SafetyPlane` e `Ring 6`.
//!
//! Todos os testes utilizam [`AssertivePhotonicFinalitySink`], um mock assertivo
//! que valida ativamente o contrato (descritor completo, `policy_epoch`,
//! `safety_plane_epoch`, `route_commitment` e unicidade `SINGLE_USE` do handle)
//! antes de devolver qualquer recibo ao gate.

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

use arkhe_core::photonic::{
    PhotonicEscalationLevel, PhotonicEvidenceError, PhotonicTelemetrySnapshot,
    PhotonicVerificationPolicy, UnavailablePhotonicProvider, DEFAULT_GNMI_POLL_INTERVAL_MS,
    DEFAULT_PREFEC_BER_L2_THRESHOLD_E12, DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12,
    PHOTONIC_EVIDENCE_ENVELOPE_KIND, PHOTONIC_TRIPWIRE_ENVELOPE_KIND,
};
use arkhe_kernel::photonic_evidence::{
    self, PhotonicFinalityRejection, PhotonicFinalityRequest, PhotonicMmrLeafKind, PhotonicMmrLog,
};
use arkhe_kernel::photonic_telemetry_collector::{
    LockFreePhotonicSnapshotBuffer, PhotonicSnapshotReader, PhotonicTelemetryCollector,
    PhotonicTelemetryCollectorConfig, PhotonicTelemetrySource,
};
use async_trait::async_trait;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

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

// ============================================================================
// Coletor assíncrono gNMI (100 ms), buffer lock-free e ancoragem MmrLog H5
// ============================================================================

fn build_snapshot(
    sequence: u64,
    observed_at_ms: u64,
    pre_fec_ber_e12: u64,
    io_fingerprint: Digest32,
) -> PhotonicTelemetrySnapshot {
    PhotonicTelemetrySnapshot {
        sequence,
        port_id_hash: PhotonicTelemetrySnapshot::hash_port_id("cpo-0/eth0"),
        observed_at_ms,
        poll_interval_ms: DEFAULT_GNMI_POLL_INTERVAL_MS,
        tx_power_dbm_milli: -1_150,
        rx_power_dbm_milli: -2_300,
        temperature_mc: 41_200,
        pre_fec_ber_e12,
        io_fingerprint,
    }
}

fn build_request(
    subject_tag: &[u8],
    expected_io_fingerprint: Digest32,
    now_ms: u64,
) -> PhotonicFinalityRequest {
    PhotonicFinalityRequest {
        subject: Digest32::blake3(b"TEST:PHOTONIC:SUBJECT:v1\0", subject_tag),
        expected_io_fingerprint,
        policy_digest: Some(Digest32::blake3(b"TEST:PHOTONIC:POLICY:v1\0", b"policy-v1")),
        causal_parents: vec![],
        now_ms,
    }
}

/// Guardrail 1.1: telemetria gNMI ausente, provedor indisponível ou snapshot obsoleto
/// devem ser rejeitados fail-closed sem gravar nenhuma folha `PhotonicEvidence` no `MmrLog`.
#[test]
fn test_missing_or_stale_gnmi_telemetry_rejected() {
    let mut mmr = PhotonicMmrLog::new();
    let expected_io = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"frame-nominal-1");

    // 1) Provedor padrão indisponível -> falha fechado sem gravar no MMR.
    let unavailable_sink = photonic_evidence::PhotonicFinalitySink::with_default_policy(Arc::new(
        UnavailablePhotonicProvider,
    ));
    let req_missing = build_request(b"tx-missing-provider", expected_io, 10_000);
    let err = unavailable_sink
        .verify_and_record(&req_missing, &mut mmr)
        .expect_err("provedor indisponível deve ser rejeitado fail-closed");
    assert!(matches!(
        err,
        PhotonicFinalityRejection::Evidence(PhotonicEvidenceError::CollectorUnavailable(_))
    ));
    assert_eq!(mmr.leaf_count(), 0);

    // 2) Buffer lock-free vazio (nenhum snapshot gNMI publicado ainda) -> MissingTelemetry.
    let buffer = Arc::new(LockFreePhotonicSnapshotBuffer::new());
    let sink = photonic_evidence::PhotonicFinalitySink::with_default_policy(Arc::new(
        PhotonicSnapshotReader::new(Arc::clone(&buffer)),
    ));
    let err_empty = sink
        .verify_and_record(&req_missing, &mut mmr)
        .expect_err("buffer lock-free vazio deve falhar fechado com MissingTelemetry");
    assert_eq!(
        err_empty,
        PhotonicFinalityRejection::Evidence(PhotonicEvidenceError::MissingTelemetry)
    );
    assert_eq!(mmr.leaf_count(), 0);

    // 3) Snapshot publicado porém obsoleto (> max_staleness_ms = 250 ms) -> StaleTelemetry.
    let stale_snapshot = build_snapshot(1, 10_000, 1_000_000, expected_io);
    buffer.publish(stale_snapshot);
    let req_stale = build_request(b"tx-stale", expected_io, 10_251);
    let err_stale = sink
        .verify_and_record(&req_stale, &mut mmr)
        .expect_err("snapshot gNMI obsoleto deve ser rejeitado fail-closed");
    assert!(matches!(
        err_stale,
        PhotonicFinalityRejection::Evidence(PhotonicEvidenceError::StaleTelemetry {
            observed_at_ms: 10_000,
            now_ms: 10_251,
            age_ms: 251,
            max_staleness_ms: 250,
        })
    ));
    assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 0);
    assert_eq!(mmr.leaf_count(), 0);
    assert_eq!(
        sink.metrics()
            .gnmi_telemetry_rejected
            .load(Ordering::Relaxed),
        2
    );
}

/// Guardrail 1.2: divergência de fingerprint de I/O via network tap é rejeitada fail-closed
/// sem contaminar o `MmrLog`, enquanto um snapshot válido é reconciliado e ancorado em H5 (`MmrLog`).
#[test]
fn test_io_fingerprint_mismatch_rejected_and_valid_reconciled_in_h5() {
    let mut mmr = PhotonicMmrLog::new();
    let buffer = Arc::new(LockFreePhotonicSnapshotBuffer::new());
    let sink = photonic_evidence::PhotonicFinalitySink::with_default_policy(Arc::new(
        PhotonicSnapshotReader::new(Arc::clone(&buffer)),
    ));

    let observed_io = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"tap-stream-observed");
    let mismatched_expected_io = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"tap-stream-tampered");

    let snap = build_snapshot(7, 20_000, 5_000_000, observed_io);
    buffer.publish(snap);

    // Divergência de fingerprint -> rejeitada fail-closed, nenhuma folha inserida no H5.
    let bad_req = build_request(b"tx-io-mismatch", mismatched_expected_io, 20_050);
    let err = sink
        .verify_and_record(&bad_req, &mut mmr)
        .expect_err("fingerprint divergente deve ser rejeitado fail-closed");
    assert_eq!(
        err,
        PhotonicFinalityRejection::Evidence(PhotonicEvidenceError::IoFingerprintMismatch {
            expected: mismatched_expected_io,
            observed: observed_io,
        })
    );
    assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 0);
    assert_eq!(
        sink.metrics()
            .io_fingerprint_mismatches
            .load(Ordering::Relaxed),
        1
    );

    // Fingerprint reconciliado -> gravado no MmrLog (H5) com EvidenceEnvelope e prova MMR válida.
    let valid_req = build_request(b"tx-io-valid", observed_io, 20_080);
    let reconciled = sink
        .verify_and_record(&valid_req, &mut mmr)
        .expect("fingerprint reconciliado deve ser aceito e gravado em H5");

    assert_eq!(reconciled.envelope.kind, PHOTONIC_EVIDENCE_ENVELOPE_KIND);
    assert_eq!(reconciled.envelope.subject, valid_req.subject);
    assert_eq!(reconciled.snapshot, snap);
    assert_eq!(reconciled.mmr_leaf_index, 0);
    assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 1);
    assert_eq!(
        mmr.leaf_index_for_record(&reconciled.envelope.record_hash.0),
        Some(0)
    );
    let proof = mmr
        .prove(reconciled.mmr_leaf_index)
        .expect("prova MMR de inclusão em H5 deve existir");
    assert_eq!(proof.leaf_index, 0);

    // Reenvio idempotente do mesmo envelope retorna o mesmo índice de folha sem duplicar no MMR.
    let reconciled_again = sink
        .verify_and_record(&valid_req, &mut mmr)
        .expect("reconciliação idempotente deve reutilizar índice de folha existente");
    assert_eq!(reconciled_again.mmr_leaf_index, reconciled.mmr_leaf_index);
    assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 1);
    assert!(sink.metrics().gnmi_telemetry_coverage_ratio() > 0.0);
    assert!(sink.metrics().io_fingerprint_reconciled_ratio() > 0.0);
}

/// Guardrail 1.3: tripwire `pre-FEC BER` (`PHOT-I12`) bloqueia a finalização nominal e escala
/// deterministicamente para `L2` (degradação) e `L2`/`L3`/`Ring6` (quarentena crítica),
/// registrando o evento de escalonamento no `MmrLog` (V1/H5).
#[test]
fn test_prefec_ber_tripwire_escalates_to_l2_l3_ring6() {
    let mut mmr = PhotonicMmrLog::new();
    let buffer = Arc::new(LockFreePhotonicSnapshotBuffer::new());
    let policy = PhotonicVerificationPolicy::default();
    let sink = photonic_evidence::PhotonicFinalitySink::new(
        Arc::new(PhotonicSnapshotReader::new(Arc::clone(&buffer))),
        policy,
    )
    .expect("política padrão deve ser válida");

    let io_fp = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"tap-stream-ber");

    // 1) Degradação acima do limiar L2 (1e-4) -> escala para L2 e grava folha de tripwire no MMR.
    let l2_snap = build_snapshot(10, 30_000, DEFAULT_PREFEC_BER_L2_THRESHOLD_E12 + 5, io_fp);
    buffer.publish(l2_snap);
    let req_l2 = build_request(b"tx-ber-l2", io_fp, 30_020);
    let rej_l2 = sink
        .verify_and_record(&req_l2, &mut mmr)
        .expect_err("pre-FEC BER >= limiar L2 deve bloquear finalização e escalar para L2");
    match rej_l2 {
        PhotonicFinalityRejection::TripwireEscalated(rec) => {
            assert_eq!(rec.level, PhotonicEscalationLevel::L2Degraded);
            assert_eq!(rec.escalation_targets, &["L2"]);
            assert_eq!(rec.envelope.kind, PHOTONIC_TRIPWIRE_ENVELOPE_KIND);
            assert_eq!(rec.mmr_leaf_index, 0);
        }
        other => panic!("esperado TripwireEscalated(L2Degraded), obtido: {other:?}"),
    }

    // 2) Violação crítica acima do limiar L3/Ring6 (1e-3) -> escala para L2, L3 e Ring6.
    let l3_snap = build_snapshot(
        11,
        30_100,
        DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12 + 42,
        io_fp,
    );
    buffer.publish(l3_snap);
    let req_l3 = build_request(b"tx-ber-l3-ring6", io_fp, 30_120);
    let rej_l3 = sink
        .verify_and_record(&req_l3, &mut mmr)
        .expect_err("pre-FEC BER >= limiar crítico deve escalar para L2/L3/Ring6");
    match rej_l3 {
        PhotonicFinalityRejection::TripwireEscalated(rec) => {
            assert_eq!(rec.level, PhotonicEscalationLevel::L3Ring6Quarantine);
            assert_eq!(rec.escalation_targets, &["L2", "L3", "Ring6"]);
            assert_eq!(rec.envelope.kind, PHOTONIC_TRIPWIRE_ENVELOPE_KIND);
            assert_eq!(rec.mmr_leaf_index, 1);
            let proof = mmr
                .prove(rec.mmr_leaf_index)
                .expect("escalonamento Ring6 deve ter prova de inclusão no MmrLog");
            assert_eq!(proof.leaf_index, 1);
        }
        other => panic!("esperado TripwireEscalated(L3Ring6Quarantine), obtido: {other:?}"),
    }

    assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 0);
    assert_eq!(
        mmr.count_kind(PhotonicMmrLeafKind::PhotonicTripwireEscalation),
        2
    );
    assert_eq!(
        sink.metrics()
            .prefec_ber_escalations
            .load(Ordering::Relaxed),
        2
    );
}

struct MockGnmiSource {
    seq: AtomicU64,
    fail_next: AtomicBool,
    io_fingerprint: Digest32,
}

#[async_trait]
impl PhotonicTelemetrySource for MockGnmiSource {
    async fn sample(&self) -> Result<PhotonicTelemetrySnapshot, String> {
        if self.fail_next.load(Ordering::Acquire) {
            return Err("timeout na subscrição gNMI".into());
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(build_snapshot(
            seq,
            50_000 + seq * 100,
            2_000_000,
            self.io_fingerprint,
        ))
    }
}

/// Verifica o coletor assíncrono desacoplado publicando snapshots no buffer lock-free
/// e a transição fail-closed quando a fonte gNMI falha.
#[tokio::test]
async fn test_async_gnmi_collector_publishes_lock_free_and_fails_closed_on_source_error() {
    let io_fp = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"tap-async-stream");
    let source = Arc::new(MockGnmiSource {
        seq: AtomicU64::new(0),
        fail_next: AtomicBool::new(false),
        io_fingerprint: io_fp,
    });

    let collector = PhotonicTelemetryCollector::start(
        source.clone(),
        PhotonicTelemetryCollectorConfig {
            poll_interval: Duration::from_millis(10),
            fail_closed_on_source_error: true,
        },
    );
    let reader = collector.reader();
    let sink =
        photonic_evidence::PhotonicFinalitySink::with_default_policy(Arc::new(reader.clone()));
    let mut mmr = PhotonicMmrLog::new();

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
    .expect("coletor assíncrono deve publicar snapshots no buffer lock-free");

    let latest = arkhe_core::photonic::PhotonicEvidenceProvider::latest_snapshot(&reader)
        .expect("leitura lock-free deve ter sucesso")
        .expect("snapshot deve estar presente");
    let req = build_request(b"tx-async-valid", io_fp, latest.observed_at_ms + 20);
    let reconciled = sink
        .verify_and_record(&req, &mut mmr)
        .expect("snapshot do coletor assíncrono deve reconciliar em H5");
    assert_eq!(reconciled.mmr_leaf_index, 0);
    assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 1);

    source.fail_next.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(2), async {
        while collector.telemetry().source_errors.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("coletor deve registrar erro da fonte gNMI");

    let req_after_err = build_request(b"tx-after-err", io_fp, latest.observed_at_ms + 40);
    let err = sink
        .verify_and_record(&req_after_err, &mut mmr)
        .expect_err("falha na fonte gNMI deve colocar o sink em modo fail-closed");
    assert!(matches!(
        err,
        PhotonicFinalityRejection::Evidence(PhotonicEvidenceError::CollectorUnavailable(_))
    ));

    collector.shutdown().await;
}

/// Quando `sqlite-activation` está habilitada, valida a ancoragem direta no `governed_execution::MmrLog`.
#[cfg(feature = "sqlite-activation")]
#[test]
fn test_photonic_finality_records_directly_into_governed_mmr_log() {
    use arkhe_kernel::governed_execution::{MmrLeafKind, MmrLog};

    let mut mmr = MmrLog::new();
    let buffer = Arc::new(LockFreePhotonicSnapshotBuffer::new());
    let sink = photonic_evidence::PhotonicFinalitySink::with_default_policy(Arc::new(
        PhotonicSnapshotReader::new(Arc::clone(&buffer)),
    ));
    let io_fp = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"tap-governed-h5");
    buffer.publish(build_snapshot(42, 90_000, 1_500_000, io_fp));

    let req = build_request(b"tx-governed-mmr", io_fp, 90_010);
    let reconciled = sink
        .verify_and_record(&req, &mut mmr)
        .expect("evidência fotônica deve ser gravada diretamente no governed_execution::MmrLog");
    assert_eq!(reconciled.mmr_leaf_index, 0);
    assert_eq!(mmr.count_kind(MmrLeafKind::PhotonicEvidence), 1);
}
