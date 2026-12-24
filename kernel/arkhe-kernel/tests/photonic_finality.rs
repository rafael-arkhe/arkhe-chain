//! Testes de integração fail-closed da Arquitetura de Governança Fotônica
//! (AGF / IETF Execution Finality) acoplada ao `ContainmentGate` (`ActionGate`),
//! `SafetyPlane` e `Ring 6`.
//!
//! Todos os testes utilizam [`AssertivePhotonicFinalitySink`], um mock assertivo
//! que valida ativamente o contrato (descritor completo, `policy_epoch`,
//! `safety_plane_epoch`, `route_commitment` e unicidade `SINGLE_USE` do handle)
//! antes de devolver qualquer recibo ao gate.

use arkhe_core::photonic::{
    ExecutionHandle, FinalityReceipt, GnmiTelemetrySample, HandleSemantics, OpticalActType,
    OpticalCandidateAct, OpticalIoFingerprint, OpticalTelemetry, PhotonicDegradationTier,
    PhotonicEvidenceProvider, PhotonicFinalityError, PhotonicFinalitySink, PhotonicPolicyEnvelope,
    PhotonicRejectionCode, RevocationState, EXECUTION_HANDLE_SINGLE_USE, GNMI_MAX_AGE_NS,
    GNMI_TELEMETRY_CADENCE_MS,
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
    let gate =
        build_gate(Arc::clone(&sink)).with_photonic_evidence_provider(
            Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>
        );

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
        );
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
    let gate =
        build_gate(Arc::clone(&sink)).with_photonic_evidence_provider(
            Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>
        );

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
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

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
    let bundle = gate.export_photonic_h5_bundle(&act, &envelope, &governed);
    let bundle_json = serde_json::to_string_pretty(&bundle).expect("serializar PhotonicH5BundleV1");

    let verifier_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/verify_photonic_receipt_v1_h5.py");
    assert!(
        verifier_script.is_file(),
        "verificador externo ausente em {}",
        verifier_script.display()
    );

    let run_verifier = |payload: &str| -> (bool, serde_json::Value) {
        let mut child = Command::new("python3")
            .arg(&verifier_script)
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("invocar python3 scripts/verify_photonic_receipt_v1_h5.py");
        {
            use std::io::Write as _;
            let stdin = child.stdin.as_mut().expect("stdin do verificador");
            stdin
                .write_all(payload.as_bytes())
                .expect("escrever bundle H5 no stdin");
        }
        let output = child.wait_with_output().expect("aguardar verificador H5");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let verdict: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!(
                "saída JSON inválida do verificador ({e}): stdout={stdout} stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (output.status.success(), verdict)
    };

    // Passo 7a: Invocação real do verificador externo no caminho válido -> exit 0 + PASS
    let (ok, verdict) = run_verifier(&bundle_json);
    assert!(
        ok,
        "verificador externo deve aprovar o bundle H5 real: {verdict}"
    );
    assert_eq!(verdict["status"], "PASS");
    assert_eq!(verdict["act_digest_hex"], bundle.act_digest_hex);
    assert_eq!(
        verdict["route_commitment_hex"],
        bundle.finality_receipt.route_commitment_hex
    );
    assert_eq!(verdict["h5_root_hex"], bundle.h5_root_hex);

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
}
